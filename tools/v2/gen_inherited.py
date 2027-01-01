#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""What the retired version 1 vectors still say about version 2.

    python tools/v2/gen_inherited.py --write   # writes archive/v1/inherited.json
    python tools/v2/gen_inherited.py --check

``weave-record/2`` incorporates canonical JSON, the zip structure and the checks of an
RFC 3161 receipt from version 1 (its §1.3). The archived version 1 cases have inputs for
these layers that ``vectors-v2/`` does not repeat. This tool turns their recorded
expectations into a table that the tests of both verifiers run:

* ``json``: a record file and the ``E_JSON_*`` code of the reader, or ``ok``;
* ``zip``: an archive and ``E_CONTAINER_ZIP``, ``E_CONTAINER_SIZE`` or ``ok``;
* ``receipt``: the first receipt of a chain, the SHA-256 imprint it must have, and its
  ``E_TS_*`` code or ``ok``.

The expectations come from the archived ``expected.json`` files, never from a verifier.
Where version 2 differs on purpose, ``DIFFERENT`` gives its answer and the reason.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import wcj  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "archive" / "v1" / "vectors"
OUTPUT = ROOT / "archive" / "v1" / "inherited.json"

CHAIN = "the defect is in the version 1 renewal chain, not in this receipt"
TABLE = "version 2 has a code of its own for the table of §9.4"
MIXED = "§9.4 T5: digestAlgorithm is SHA-256 and the signature algorithm uses SHA-384"
DIFFERENT = {
    "json jcs/top-level-array-shallow": ("ok", "canonical JSON; that a record is an object is judged later"),
    "zip container/readable-declared-size-excluded": (
        "E_CONTAINER_SIZE", "version 2 has no readable/ directory, so its size counts (§1.5)"),
    "zip container/zip-entry-check-before-crc": (
        "E_CONTAINER_ZIP", "the path fails first in a container; the table reads every member"),
    "receipt integrity-levels/l2-renewal-broken-with-schema-receipt": ("ok", CHAIN),
    "receipt integrity-levels/l2-renewal-cycle-unreachable": ("ok", CHAIN),
    "receipt integrity-levels/l2-renewal-fork": ("ok", CHAIN),
    "receipt integrity-levels/l2-renewal-number-decreases": ("ok", CHAIN),
    "receipt integrity-levels/l2-renewal-three-receipts-in-path-order": ("ok", CHAIN),
    "receipt integrity-levels/l2-renewal-unlisted-receipt-array-order": ("ok", "a file is unlisted"),
    "receipt integrity-levels/l2-unlisted-receipt-file": ("ok", "a file is unlisted"),
    "receipt integrity-levels/l2-renewal-file-error-array-order": (
        "E_TS_CMS", "version 1 compares the digest of the changed receipt first"),
    "receipt integrity-levels/l2-ts-signature-key-type-mismatch": (
        "E_TS_ALGORITHM", TABLE),
    "receipt integrity-levels/l2-ts-check10-rsa-1024": ("E_TS_ALGORITHM", TABLE),
    "receipt integrity-levels/l2-ts-check10-rsa-exponent-2-pow-256-plus-1": ("E_TS_ALGORITHM", TABLE),
    "receipt integrity-levels/l2-ts-check10-rsa-exponent-3": ("E_TS_ALGORITHM", TABLE),
    "receipt integrity-levels/l2-ts-signer-p384-with-rsa-algorithm": ("E_TS_ALGORITHM", TABLE),
    "receipt integrity-levels/l2-ts-check10-ecdsa-r-nonminimal": ("E_TS_ALGORITHM", MIXED),
    "receipt integrity-levels/l2-ts-check10-ecdsa-s-plus-order": ("E_TS_ALGORITHM", MIXED),
    "receipt integrity-levels/l2-ts-check10-ecdsa-trailing-octet": ("E_TS_ALGORITHM", MIXED),
    "receipt integrity-levels/l2-ts-signer-p384-sha384": ("E_TS_ALGORITHM", MIXED),
    "receipt integrity-levels/l2-ts-signer-p384-signature-tampered": ("E_TS_ALGORITHM", MIXED),
    "receipt integrity-levels/l2-digest-algorithm-unsupported": (
        "E_TS_IMPRINT", "§9.4 T2: the hash of the imprint is not the listed one"),
    "receipt integrity-levels/l2-signer-digest-algorithm-unsupported": (
        "E_TS_CMS", "§9.4 T7: SHA-384 is permitted, but the messageDigest is a SHA-256 value"),
}


RECEIPT_CODES = {"E_TS_SCHEMA", "E_TS_IMPRINT", "E_TS_CMS", "E_TS_CERT"}


def _receipt(case: Path, expected: dict) -> tuple[Path, str, str] | str | None:
    """The first receipt of a case with its imprint and code; or why the case says nothing
    about it; or ``None`` for a case without a receipt."""
    container = case / "container"
    files = list(container.glob("signatures/*.tsr"))
    if not files:
        return None
    manifest = json.loads((container / "manifest.json").read_text(encoding="utf-8"))
    attestation = json.loads((container / "signatures/manifest.sig.json").read_text(encoding="utf-8"))
    first = [entry for entry in attestation["timestamps"] if entry.get("renews") is None]
    if len(first) != 1 or not (container / first[0]["path"]).is_file():
        return "no single first receipt"
    reported = (expected.get("expected_container") or {}).get("timestamps") or []
    state = [entry for entry in reported if entry.get("path") == first[0]["path"]]
    errors = set(expected["errors"])
    if state and state[0]["state"] != "invalid":
        code = "ok"
    elif state:
        (code,) = [code for code in errors if code.startswith("E_TS_")]
    elif len(files) != 1:
        return "several receipts and no state of the first"
    elif len(errors & RECEIPT_CODES) == 1:
        (code,) = errors & RECEIPT_CODES
    elif errors <= {"E_TS_UNTRUSTED"}:
        code = "ok"
    else:
        return "another error decides"
    imprint = hashlib.sha256(b"weave-record/1/manifest-digest\n" + wcj.canonicalize(manifest))
    return container / first[0]["path"], imprint.hexdigest(), code


def table() -> tuple[list[dict], Counter]:
    entries, used, skipped = [], set(), Counter()

    def add(layer: str, case: Path, file: Path, code: str, **more: str) -> None:
        name = f"{layer} {case.relative_to(VECTORS).as_posix()}"
        entry = {"layer": layer, "file": file.relative_to(ROOT).as_posix(), "expected": code, **more}
        if name in DIFFERENT:
            used.add(name)
            answer, reason = DIFFERENT[name]
            if answer == code:
                raise SystemExit(f"{name}: not different")
            entry.update(expected=answer, version_1=code, reason=reason)
        entries.append(entry)

    for path in sorted(VECTORS.glob("*/*/expected.json")):
        expected, case = json.loads(path.read_text(encoding="utf-8")), path.parent
        target, errors = case / expected["input"], expected["errors"]
        if expected["target"] == "record":
            add("json", case, target, next((c for c in errors if c.startswith("E_JSON_")), "ok"))
        elif target.suffix == ".zip" and "1.0" not in (expected.get("args") or ()):
            known = ("E_CONTAINER_ZIP", "E_CONTAINER_SIZE")
            add("zip", case, target, next((c for c in errors if c in known), "ok"))
        receipt = _receipt(case, expected)
        if isinstance(receipt, str):
            skipped[receipt] += 1
        elif receipt is not None:
            add("receipt", case, receipt[0], receipt[2], imprint=receipt[1])
    if used != set(DIFFERENT):
        raise SystemExit(f"no such case: {sorted(set(DIFFERENT) - used)}")
    return entries, skipped


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write", action="store_true")
    group.add_argument("--check", action="store_true")
    args = parser.parse_args()
    entries, skipped = table()
    text = "[\n" + ",\n".join(json.dumps(e, sort_keys=True, ensure_ascii=False) for e in entries) + "\n]\n"
    if args.write:
        OUTPUT.write_text(text, encoding="utf-8")
    elif not OUTPUT.is_file() or OUTPUT.read_text(encoding="utf-8") != text:
        print("archive/v1/inherited.json is not what this tool writes", file=sys.stderr)
        return 1
    print(f"{len(entries)} entries, {len(DIFFERENT)} with another answer in version 2")
    for reason, count in sorted(skipped.items()):
        print(f"{count} cases with a receipt not used: {reason}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
