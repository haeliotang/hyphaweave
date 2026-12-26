#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Extract the external known-answer tests of ``vectors-v2/external/``.

The upstream files are downloaded by hand into one directory (the URLs are in
``vectors-v2/external/SOURCE.json``); this script never uses the network.  It
checks the SHA-256 of every upstream file, then writes the extracts and
``SHA256SUMS``.  With ``--check`` it writes nothing and compares.

    python tools/v2/extract_external.py <download-dir> [--check]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "vectors-v2" / "external"


def _group(data: bytes, parameter_set: str) -> bytes:
    """One ACVP file reduced to its external/pure groups of one parameter set."""
    value = json.loads(data)
    groups = [
        group
        for group in value["testGroups"]
        if group["parameterSet"] == parameter_set
        and group["signatureInterface"] == "external"
        and group["preHash"] == "pure"
    ]
    if not groups:
        raise SystemExit("no external/pure group for " + parameter_set)
    value["testGroups"] = groups
    return (json.dumps(value, indent=1, ensure_ascii=True) + "\n").encode()


def _rfc_excerpt(data: bytes) -> bytes:
    """The lines of RFC 10073 Appendix E for the message and one test case, verbatim."""
    lines = data.decode("utf-8").split("\n")
    start = next(i for i, line in enumerate(lines) if line.startswith('   "m": "'))
    stop = next(i for i in range(start, len(lines)) if lines[i].startswith('   "tests": ['))
    case = next(
        i
        for i, line in enumerate(lines)
        if line == '   "tcId": "id-MLDSA65-Ed25519-SHA512",'
    )
    end = next(i for i in range(case, len(lines)) if lines[i].rstrip(",") == "   }")
    return ("\n".join(lines[start:stop] + lines[case:end]) + "\n").encode()


def build(downloads: Path) -> dict[str, bytes]:
    source = json.loads((OUT / "SOURCE.json").read_text())
    out: dict[str, bytes] = {}
    for entry in source["files"]:
        data = (downloads / entry["download_name"]).read_bytes()
        if hashlib.sha256(data).hexdigest() != entry["upstream_sha256"]:
            raise SystemExit("unexpected upstream bytes: " + entry["download_name"])
        how = entry["extract"]
        if how == "verbatim":
            result = data
        elif how == "rfc10073-case":
            result = _rfc_excerpt(data)
        else:
            result = _group(data, how)
        out[entry["path"]] = result
    out["SHA256SUMS"] = "".join(
        "%s  %s\n" % (hashlib.sha256(out[path]).hexdigest(), path) for path in sorted(out)
    ).encode()
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("downloads", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    bad = 0
    for path, data in build(args.downloads).items():
        target = OUT / path
        if args.check:
            if not target.is_file() or target.read_bytes() != data:
                print("differs: " + path)
                bad = 1
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            print("%8d %s" % (len(data), path))
    return bad


if __name__ == "__main__":
    sys.exit(main())
