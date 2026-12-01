#!/usr/bin/env bash
#
# Write the seed corpora for the fuzz targets.
#
# Both corpora are built out of the tree itself, so they cost nothing to carry
# and they stay in step with what hashcat accepts: the rules ship in rules/ and
# the example hash of every mode is the ST_HASH in its module. A mode that also
# reads the lines of former modes gets one of each form from LEGACY_SEEDS below.
#
# Usage:
#   tools/fuzz/seeds.sh <outdir> [mode ...]
#
# Writes <outdir>/rule, <outdir>/tokenizer and one <outdir>/parse_<mode> per
# mode named on the command line, one input per file.

set -eu

OUTDIR=${1:-}

if [ -z "$OUTDIR" ]; then
  echo "usage: tools/fuzz/seeds.sh <outdir> [mode ...]" >&2
  exit 2
fi

shift || true

MODES=("$@")

if [ ! -f src/rp.c ]; then
  echo "error: run this from the hashcat source root" >&2
  exit 2
fi

rm -rf "${OUTDIR}/rule" "${OUTDIR}/tokenizer"
mkdir -p "${OUTDIR}/rule" "${OUTDIR}/tokenizer"

python3 - "$OUTDIR" "${MODES[@]}" <<'PY'
import glob
import hashlib
import os
import re
import sys

outdir = sys.argv[1]

# 1. rules. A handful of files rather than all of them: the big generated ones
# repeat the same commands with different operands, which the fuzzer varies far
# better than a corpus can. What matters is that every command appears.

RULE_FILES = [
    "rules/best66.rule",
    "rules/combinator.rule",
    "rules/leetspeak.rule",
    "rules/oscommerce.rule",
    "rules/specific.rule",
    "rules/toggles1.rule",
    "rules/toggles2.rule",
    "rules/top10_2025.rule",
    "rules/InsidePro-PasswordsPro.rule",
]

seen = set()
written = 0

for path in RULE_FILES:
    if not os.path.exists(path):
        continue

    with open(path, "rb") as fh:
        for line in fh:
            line = line.rstrip(b"\r\n")

            if not line or line.startswith(b"#"):
                continue

            if line in seen:
                continue

            seen.add(line)

            name = hashlib.sha1(line).hexdigest()[:16]

            with open(os.path.join(outdir, "rule", name), "wb") as out:
                out.write(line)

            written += 1

print("seeds: %d rules" % written)

# 2. tokenizer. Every input carries its own token spec, so a seed is that
# header followed by an example hash. The header asks for as many tokens as the
# line has fields, split on the separator the line actually uses, with no
# attribute set and no length limit that would reject the line before it is
# split. From there the fuzzer varies the spec and the line together.

MAX_FUZZ_TOKENS = 8

def header(token_cnt, sep):
    out = bytearray()
    out.append(token_cnt - 1)   # the target reads this modulo MAX_FUZZ_TOKENS
    out.append(0)               # signature "$test$", unused while no token verifies one

    for _ in range(token_cnt):
        out += b"\x00\x00"      # attributes
        out.append(sep)         # separator
        out.append(0)           # len_min
        out.append(255)         # len_max, as an offset above len_min

    return bytes(out)

# ST_HASH as the module spells it. C joins adjacent string literals, and a long example hash
# is sometimes written as several of them, so every literal up to the ';' is taken. A module
# whose ST_HASH is NULL or not a literal gives None.

ST_HASH_RE = re.compile(r'static const char \*ST_HASH\s*=\s*((?:\s*"(?:[^"\\]|\\.)*")+)\s*;')
LITERAL_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')

def st_hash(source):
    match = ST_HASH_RE.search(source)

    if match is None:
        return None

    text = "".join(LITERAL_RE.findall(match.group(1)))

    try:
        return text.encode("utf-8").decode("unicode_escape").encode("latin1")
    except (UnicodeDecodeError, UnicodeEncodeError):
        return None

written = 0

for path in sorted(glob.glob("src/modules/module_*.c")):
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        source = fh.read()

    line = st_hash(source)

    if not line:
        continue

    for sep in (b":", b"$", b"*"):
        fields = line.count(sep) + 1

        if fields < 2:
            continue

        token_cnt = min(fields, MAX_FUZZ_TOKENS)

        seed = header(token_cnt, sep[0]) + line

        name = hashlib.sha1(seed).hexdigest()[:16]

        with open(os.path.join(outdir, "tokenizer", name), "wb") as out:
            out.write(seed)

        written += 1

print("seeds: %d tokenizer inputs" % written)

# A mode that also reads the lines of the modes it took over has a parser for them that its
# example hash does not reach, so one line of each such form goes in beside it.

LEGACY_SEEDS = {
    46100: [
        # zip2john: a deflated member in full and two cut to 36 bytes, and zip2john -c, where
        # every member is cut to 36 bytes or fewer
        (
            "$pkzip$3*1*1*0*8*24*7745*12e9b58c384eaf89e31899b68c83ff07057072beb86f32925e1068ee0fb140b"
            "4fbdfdbc9*1*0*8*24*7745*502bcea3bff1966f7386602b4225db427605bef97dfe8a122a275ef72dd791eb"
            "cda07dfc*2*0*17*3e8*51a02e01*0*3f*8*17*7745*dabeea19d91d3f75905b04376eb0474b970824197853"
            "a1*$/pkzip$"
        ),
        (
            "$pkzip$3*1*1*0*8*17*7745*dabeea19d91d3f75905b04376eb0474b970824197853a1*1*0*8*24*7745*12"
            "e9b58c384eaf89e31899b68c83ff07057072beb86f32925e1068ee0fb140b4fbdfdbc9*1*0*8*24*7745*502"
            "bcea3bff1966f7386602b4225db427605bef97dfe8a122a275ef72dd791ebcda07dfc*$/pkzip$"
        ),
        # the former modes 17200, 17225 and 17230
        (
            "$pkzip2$1*1*2*0*e3*1c5*eda7a8de*0*28*8*e3*eda7*5096*a9fc1f4e951c8fb3031a6f903e5f4e3211c8"
            "fdc4671547bf77f6f682afbfcc7475d83898985621a7af9bccd1349d1976500a68c48f630b7f22d7a0955524"
            "d768e34868880461335417ddd149c65a917c0eb0a4bf7224e24a1e04cf4ace5eef52205f4452e66ded937db9"
            "545f843a68b1e84a2e933cc05fb36d3db90e6c5faf1bee2249fdd06a7307849902a8bb24ec7e8a0886a4544c"
            "a47979a9dfeefe034bdfc5bd593904cfe9a5309dd199d337d3183f307c2cb39622549a5b9b8b485b7949a480"
            "3f63f67ca427a0640ad3793a519b2476c52198488e3e2e04cac202d624fb7d13c2*$/pkzip2$"
        ),
        (
            "$pkzip2$3*1*1*0*0*24*3e2c*3ef8*0619e9d17ff3f994065b99b1fa8aef41c056edf9fa4540919c109742d"
            "cb32f797fc90ce0*1*0*8*24*431a*3f26*18e2461c0dbad89bd9cc763067a020c89b5e16195b1ac5fa7fb13"
            "bd246d000b6833a2988*2*0*23*17*1e3c1a16*2e4*2f*0*23*1e3c*3f2d*54ea4dbc711026561485bbd191b"
            "f300ae24fa0997f3779b688cdad323985f8d3bb8b0c*$/pkzip2$"
        ),
        (
            "$pkzip2$8*1*1*0*8*24*a425*8827*3bd479d541019c2f32395046b8fbca7e1dca218b9b5414975be49942c"
            "3536298e9cc939e*1*0*8*24*2a74*882a*537af57c30fd9fd4b3eefa9ce55b6bff3bbfada237a7c1dace8eb"
            "f3bb0de107426211da3*1*0*8*24*2a74*882a*5f406b4858d3489fd4a6a6788798ac9b924b5d0ca8b8e5a63"
            "71739c9edcfd28c82f75316*1*0*8*24*2a74*882a*1843aca546b2ea68bd844d1e99d4f74d86417248eb48d"
            "d5e956270e42a331c18ea13f5ed*1*0*8*24*2a74*882a*aca3d16543bbfb2e5d2659f63802e0fa5b33e0a1f"
            "8ae47334019b4f0b6045d3d8eda3af1*1*0*8*24*2a74*882a*fbe0efc9e10ae1fc9b169bd060470bf3e39f0"
            "9f8d83bebecd5216de02b81e35fe7e7b2f2*1*0*8*24*2a74*882a*537886dbabffbb7cac77deb01dc847608"
            "94524e6966183b4478a4ef56f0c657375a235a1*1*0*8*24*eda7*5096*40eb30ef1ddd9b77b894ed46abf19"
            "9b480f1e5614fde510855f92ae7b8026a11f80e4d5f*$/pkzip2$"
        ),
    ],
    46200: [
        "$zip2$*0*1*0*0675369741458183*5dc5*0**36b85538918416712640*$/zip2$",
    ],
    46300: [
        (
            "$zip3$*0*1*128*0*b4630625c92b6e7848f6fd86*df2f62611b3d02d2c7e05a48dad57c7d93b0bac1362261"
            "ab533807afb69db856676aa6e350320130b5cbf27c55a48c0f75739654ac312f1cf5c37149557fc88a92c7e3"
            "dde8d23edd2b839036e88092a708b7e818bf1b6de92f0efb5cce184cceb11db6b3ca0527d0bdf1f1137ee666"
            "0d9890928cd80542ac1f439515519147c14d965b5ba107c6227f971e3e115170bf*0*0*0*file.txt"
        ),
    ],
    46310: [
        (
            "$zip3$*0*1*192*0*53ff2de8c280778e1e0ab997*603eb37dbab9ea109e2c405e37d8cae1ec89e1e0d0b9ce"
            "5bf55d1b571c343b6a3df35fe381c30249cb0738a9b956ba8e52dfc5552894296300446a771032776c811ff8"
            "a71d9bb3c4d6c37016c027e41fea2d157d5b0ce17804b1d7c1606b7c1121d37851bd705e001f2cd755bbf305"
            "966d129a17c1d48ff8e87cfa41f479090cd456527db7d1d43f9020ad8e73f851a5*0*0*0*file.txt"
        ),
    ],
    46320: [
        (
            "$zip3$*0*1*256*0*39bff47df6152a0214d7a967*65ff418ffb3b1198cccdef0327c03750f328d6dd5287e0"
            "0e4c467f33b92a6ef40a74bb11b5afad61a6c3c9b279d8bd7961e96af7b470c36fc186fd3cfe059107021c9d"
            "ea0cf206692f727eeca71f18f5b0b6ee1f702b648bba01aa21c7b7f3f0f7d547838aad46868155a04214f22f"
            "eef7b31d7a15e1abe6dba5e569c62ee640783bb4a54054c2c69e93ece9f1a2af9d*0*0*0*file.txt"
        ),
    ],
    46400: [
        "f1eff5c0368d10311dcfc419",
    ],
    46410: [
        "f1eff5c0368d10311dcfc419",
    ],
}

# 3. one directory per parser target, holding that mode's example hash. One
# seed is enough to start from: it is a line the parser accepts all the way
# through, which is the only input a mutation has to begin with.

for mode in sys.argv[2:]:
    path = "src/modules/module_%s.c" % mode

    if not os.path.exists(path):
        continue

    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        line = st_hash(fh.read())

    # The directory is made even without an example hash (14600 has ST_HASH NULL): fuzz.yml hands
    # it to libFuzzer, which exits on a corpus directory that does not exist.

    target = os.path.join(outdir, "parse_%d" % int(mode))

    os.makedirs(target, exist_ok=True)

    if not line:
        print("seeds: no example hash for -m %d, its seed directory is empty" % int(mode))

        continue

    with open(os.path.join(target, "example"), "wb") as out:
        out.write(line)

    legacy = LEGACY_SEEDS.get(int(mode), [])

    for n, text in enumerate(legacy):
        with open(os.path.join(target, "legacy_%d" % n), "wb") as out:
            out.write(text.encode("ascii"))

    print("seeds: %d line(s) for -m %d" % (1 + len(legacy), int(mode)))
PY
