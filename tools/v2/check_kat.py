#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Run the external known-answer tests against the pinned Python libraries.

This tool does not use a verifier of this repository.  It shows that the
libraries accept and refuse what the upstream test data says, through the calls
that ``weave-record/2`` needs (pure ML-DSA-65 with a context, pure
SLH-DSA-SHA2-192s with a context, and the RFC 10073 composite), and that the
strict Ed25519 profile of the format accepts an RFC 10073 signature.

ML-DSA-65 is run in pycryptodome and in ``cryptography``; SLH-DSA is only
available in pycryptodome.  Exit code 0 when every test gives its documented
result, otherwise 1.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any, Callable

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

import edcraft  # noqa: E402

from Crypto.PublicKey import MLDSA, SLHDSA, Hybrid  # noqa: E402
from Crypto.Signature import composite, mldsa, slhdsa  # noqa: E402
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import mldsa as pyca_mldsa  # noqa: E402

DATA = TOOLS.parent / "vectors-v2" / "external"
PREFIX = b"CompositeAlgorithmSignatures2025"
LABEL = b"COMPSIG-MLDSA65-Ed25519-SHA512"

# Pinned totals: (accepted, refused).  A changed data file or a skipped test fails.
EXPECTED_COUNTS = json.loads((DATA / "EXPECTED_COUNTS.json").read_text())


def mldsa_pycryptodome(pk: bytes, msg: bytes, sig: bytes, ctx: bytes) -> bool:
    try:
        key = MLDSA.construct(param_set=MLDSA.ParamSet.ML_DSA_65, pk=pk)
        mldsa.new(key, context=ctx).verify(msg, sig)
    except ValueError:
        return False
    return True


def mldsa_pyca(pk: bytes, msg: bytes, sig: bytes, ctx: bytes) -> bool:
    try:
        pyca_mldsa.MLDSA65PublicKey.from_public_bytes(pk).verify(sig, msg, ctx)
    except (InvalidSignature, ValueError):
        return False
    return True


def slhdsa_pycryptodome(pk: bytes, msg: bytes, sig: bytes, ctx: bytes) -> bool:
    try:
        key = SLHDSA.construct(param_set=SLHDSA.ParamSet.SLH_DSA_SHA2_192s, pk=pk)
        slhdsa.new(key, context=ctx).verify(msg, sig)
    except ValueError:
        return False
    return True


Verify = Callable[[bytes, bytes, bytes, bytes], bool]


class Suite:
    def __init__(self) -> None:
        self.failures: list[str] = []
        self.counts: dict[str, list[int]] = {}

    def case(self, name: str, label: str, got: bool, want: bool) -> None:
        self.counts.setdefault(name, [0, 0])[0 if got else 1] += 1
        if got != want:
            self.failures.append("%s %s: got %s, want %s" % (name, label, got, want))


def hashes(suite: Suite) -> None:
    listed = set()
    for line in (DATA / "SHA256SUMS").read_text().splitlines():
        digest, path = line.split("  ", 1)
        listed.add(path)
        if hashlib.sha256((DATA / path).read_bytes()).hexdigest() != digest:
            suite.failures.append("SHA-256 differs: " + path)
    source = json.loads((DATA / "SOURCE.json").read_text())
    if listed != {entry["path"] for entry in source["files"]}:
        suite.failures.append("SHA256SUMS and SOURCE.json list different files")


def wycheproof(suite: Suite, name: str, verify: Verify) -> None:
    data = json.loads((DATA / "wycheproof" / "mldsa_65_verify_test.json").read_text())
    total = 0
    for group in data["testGroups"]:
        pk = bytes.fromhex(group["publicKey"])
        for test in group["tests"]:
            total += 1
            got = verify(
                pk,
                bytes.fromhex(test["msg"]),
                bytes.fromhex(test["sig"]),
                bytes.fromhex(test.get("ctx", "")),
            )
            suite.case(name, "tcId %d" % test["tcId"], got, test["result"] == "valid")
    if total != data["numberOfTests"]:
        suite.failures.append(name + ": number of tests")


def acvp(suite: Suite, name: str, file: str, verify: Verify) -> None:
    data = json.loads((DATA / "acvp" / file).read_text())
    for group in data["testGroups"]:
        for test in group["tests"]:
            got = verify(
                bytes.fromhex(test["pk"]),
                bytes.fromhex(test["message"]),
                bytes.fromhex(test["signature"]),
                bytes.fromhex(test["context"]),
            )
            suite.case(name, "tcId %d" % test["tcId"], got, test["testPassed"])


def rfc10073_case() -> dict[str, bytes]:
    """Members of the verbatim RFC excerpt, with its line wrapping removed."""
    text = (DATA / "rfc10073" / "id-MLDSA65-Ed25519-SHA512.txt").read_text()
    out: dict[str, Any] = {}
    for name, value in re.findall(r'"(\w+)": "([^"]*)"', text):
        if name != "tcId":
            out[name] = base64.b64decode(re.sub(r"\s", "", value), validate=True)
    return out


def rfc10073(suite: Suite) -> None:
    case = rfc10073_case()
    param = Hybrid.ParamSet.MLDSA65_ED25519_SHA512
    public = Hybrid.construct(param_set=param, pk=case["pk"])
    ed_public = case["pk"][1952:]
    for name, ctx in (("s", b""), ("sWithContext", case["ctx"])):
        signature = case[name]
        if (len(case["pk"]), len(signature)) != (1984, 3373):
            suite.failures.append("rfc10073: lengths")
        rep = PREFIX + LABEL + bytes([len(ctx)]) + ctx + hashlib.sha512(case["m"]).digest()

        def library(sig: bytes, context: bytes = ctx) -> bool:
            try:
                composite.new(public, "rfc10073", context=context).verify(case["m"], sig)
            except ValueError:
                return False
            return True

        def parts(sig: bytes, rep: bytes = rep) -> tuple[bool, bool, bool]:
            return (
                mldsa_pycryptodome(case["pk"][:1952], rep, sig[:3309], LABEL),
                mldsa_pyca(case["pk"][:1952], rep, sig[:3309], LABEL),
                edcraft.verify_structural(ed_public, rep, sig[3309:]) is None,
            )

        suite.case("rfc10073-composite", name, library(signature), True)
        # The construction of section 3.3 of the specification, component by component.
        for i, got in enumerate(parts(signature)):
            suite.case("rfc10073-components", "%s part %d" % (name, i), got, True)
        # Negative controls written here; they are not part of the RFC.
        for position, broken in ((0, 0), (3308, 1), (3309, 2), (3372, 2)):
            bad = bytearray(signature)
            bad[position] ^= 1
            suite.case("rfc10073-composite", "%s flip %d" % (name, position), library(bytes(bad)), False)
            suite.case(
                "rfc10073-components",
                "%s flip %d" % (name, position),
                all(parts(bytes(bad))),
                False,
            )
        suite.case("rfc10073-composite", name + " other context", library(signature, b"x"), False)
    signer = Hybrid.construct(param_set=param, sk=case["sk"])
    if signer.pk != case["pk"]:
        suite.failures.append("rfc10073: sk does not give pk")
    signature = composite.new(signer, "rfc10073", deterministic=True).sign(case["m"])
    try:
        composite.new(public, "rfc10073").verify(case["m"], signature)
        got = True
    except ValueError:
        got = False
    suite.case("rfc10073-composite", "new signature", got, True)


def main() -> int:
    suite = Suite()
    hashes(suite)
    wycheproof(suite, "wycheproof-mldsa65-pycryptodome", mldsa_pycryptodome)
    acvp(suite, "acvp-mldsa65-pycryptodome", "ML-DSA-65-sigVer-external-pure.json", mldsa_pycryptodome)
    try:
        wycheproof(suite, "wycheproof-mldsa65-cryptography", mldsa_pyca)
        acvp(suite, "acvp-mldsa65-cryptography", "ML-DSA-65-sigVer-external-pure.json", mldsa_pyca)
    except UnsupportedAlgorithm as exc:
        suite.failures.append("cryptography has no ML-DSA-65: %s" % exc)
    acvp(
        suite,
        "acvp-slhdsa-sha2-192s-pycryptodome",
        "SLH-DSA-SHA2-192s-sigVer-external-pure.json",
        slhdsa_pycryptodome,
    )
    rfc10073(suite)
    if suite.counts != EXPECTED_COUNTS:
        suite.failures.append("the numbers of accepted and refused tests are not the pinned ones")
    for name, (accepted, refused) in sorted(suite.counts.items()):
        print("%-40s accepted %3d  refused %3d" % (name, accepted, refused))
    for failure in suite.failures:
        print("FAIL " + failure)
    print("KAT: " + ("FAILED" if suite.failures else "ok"))
    return 1 if suite.failures else 0


if __name__ == "__main__":
    sys.exit(main())
