#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Demonstrations of the version 1 findings S-01 and S-19 (security/advisories/).

Builds each attack from the public test keys of this repository, runs one or
more version 1 verifiers on it, and checks three things for every case: the
attack is accepted by default (this is what the specification says, so a
verifier that refuses it by default is not conforming); a control is refused;
and the attack is refused with the stricter option made for it.

Usage:
    python tools/security_demos.py --verifier hyphaweave-verify [--verifier <other>]
                                   [--work-dir DIR] [--sweep]

``--sweep`` also checks, on every committed ``key-lifecycle`` container case,
that the stricter options never make a verdict better, and change nothing where
they have nothing to act on.

Exit status: 0 = every expectation holds for every verifier, 1 = otherwise.
"""

from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import edcraft  # noqa: E402
import gen_vectors_extra as extra  # noqa: E402  (the test timestamp authority)
import recordlib as r  # noqa: E402

VECTORS = REPO_ROOT / "vectors"
KEYSET = VECTORS / "keys" / "keyset"
RESCUE = "--no-compromise-rescue"
STRICT = "--strict-revocations"
GOOD = ("valid", "erased")


def _write(directory: pathlib.Path, files: dict[str, bytes]) -> pathlib.Path:
    for name, data in files.items():
        (directory / name).parent.mkdir(parents=True, exist_ok=True)
        (directory / name).write_bytes(data)
    return directory


def _seed(key_id: str) -> bytes:
    for path in sorted((VECTORS / "keys").glob("*.seed")):
        raw = path.read_bytes()
        seed = raw if len(raw) == 32 else bytes.fromhex(raw.decode("ascii").strip())
        if edcraft.ed25519_key_id(edcraft.public_from_seed(seed)) == key_id:
            return seed
    raise SystemExit("no public test key has the identifier " + key_id)


def _other_signature(seed: bytes, message: bytes, tag: bytes) -> bytes:
    """A second valid Ed25519 signature of ``message``: another nonce than RFC 8032's."""
    digest = hashlib.sha512(seed).digest()
    scalar = (int.from_bytes(digest[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    nonce = int.from_bytes(hashlib.sha512(tag).digest(), "little") % edcraft.L
    public = edcraft.public_from_seed(seed)
    commitment = edcraft.encode_point(edcraft.point_mul(nonce, edcraft.BASE))
    challenge = edcraft.challenge(commitment, public, message)
    return commitment + ((nonce + challenge * scalar) % edcraft.L).to_bytes(32, "little")


def _stamped(records: list[dict], signers: tuple[str, ...], gen_time=None) -> dict[str, bytes]:
    """An L2 container whose manifest the test authority stamped at ``gen_time``.

    The default time is 2026-11-01. The records may be signed before or after:
    the stamped value, the manifest digest, does not depend on any signature.
    """
    files = r.build_container(records, level="L2", manifest_signers=signers)
    manifest = extra.parse(files["manifest.json"])
    imprint = bytes.fromhex(r.manifest_digest(extra.canonical(manifest))[len("sha256:"):])
    receipt = extra._crafted_tsr(imprint, gen_time=gen_time)
    files, digest = extra._seal_with_timestamps(
        files, manifest, [("signatures/timestamp-1.tsr", receipt, None)]
    )
    sigfile = extra.parse(files["signatures/manifest.sig.json"])
    sigfile["signatures"] = r.manifest_sigfile(digest, signers)["signatures"]
    files["signatures/manifest.sig.json"] = extra.canonical(sigfile)
    return files


class Case:
    def __init__(self, name, what, container, keys, trust, option, attack=True):
        self.name, self.what, self.container, self.keys = name, what, container, keys
        self.trust, self.option, self.attack = trust, option, attack


def build_cases(work: pathlib.Path) -> list[Case]:
    cases: list[Case] = []

    # S-01, container record: a signature made after the receipt.
    source = VECTORS / "key-lifecycle" / "compromise-rescued-by-timestamp"
    container = pathlib.Path(shutil.copytree(source / "container", work / "s01-record"))
    target = next(
        path
        for path in sorted((container / "records").iterdir())
        if json.loads(path.read_bytes())["id"] == "record-before-compromise"
    )
    record = json.loads(target.read_bytes())
    old = record["sigs"][0]["value"]
    forged = _other_signature(
        _seed(record["actor"]["key"]), r.sig_message(record), b"made long after the receipt"
    )
    new = base64.urlsafe_b64encode(forged).rstrip(b"=").decode("ascii")
    assert new != old
    target.write_bytes(target.read_bytes().replace(old.encode("ascii"), new.encode("ascii")))
    cases.append(
        Case(
            "S-01 record",
            "signature of the compromised key replaced by one made after the receipt",
            container, KEYSET, source / "tsa.crt.pem", RESCUE,
        )
    )

    # S-01, content the victim never signed: written and stamped before the
    # compromise without any key, signed with the stolen key afterwards.
    compromise = "2026-12-01T00:00:00.000Z"
    owner = r.key_revocation(
        "key-compromised", reason="key-compromise", effective_at=compromise,
        signer_name="human-1", record_id="owner-revokes-the-stolen-key",
    )
    keys = pathlib.Path(shutil.copytree(KEYSET, work / "s01-content-keys"))
    (keys / "owner-revocation.json").write_bytes(r.canonical_file(owner))
    never_signed = r.signed(
        r.note("never-signed-by-the-owner", key_name="key-compromised", stage="accepted",
               recorded_at=r.T1),
        "key-compromised",
    )
    authority = VECTORS / "keys" / "tsa" / "tsa.crt.pem"
    cases.append(
        Case("S-01 new content", "content stamped without a key, signed with the stolen key later",
             _write(work / "s01-content", _stamped([never_signed], ("key-compromised",))),
             keys, authority, RESCUE)
    )
    at_compromise = datetime.datetime(2026, 12, 1, tzinfo=datetime.timezone.utc)
    cases.append(
        Case("S-01 content control", "the same with a receipt at the time of the compromise",
             _write(work / "s01-content-control",
                    _stamped([never_signed], ("key-compromised",), gen_time=at_compromise)),
             keys, authority, RESCUE, attack=False)
    )

    # S-01, keyset record: a declaration made and signed after the compromise.
    source = VECTORS / "key-lifecycle" / "receipt-rescues-keyset-owner-cosignature"
    original = json.loads((KEYSET / "key-declared-program-1.json").read_bytes())
    declaration = {name: value for name, value in original.items() if name != "sigs"}
    declaration["id"] = "declared-after-the-compromise"
    declaration["recorded_at"] = "2026-12-28T00:00:00.000Z"
    for name, signers in (("s01-keyset", ["human-1", "program-1"]), ("s01-keyset-control", ["program-1"])):
        keys = pathlib.Path(shutil.copytree(KEYSET, work / name))
        (keys / "key-declared-program-1.json").unlink()
        (keys / "declared-after-the-compromise.json").write_bytes(
            r.canonical_file(r.signed(dict(declaration), signers))
        )
        if name.endswith("control"):
            cases.append(
                Case("S-01 keyset control", "the same declaration without the stolen key's signature",
                     source / "container", keys, source / "tsa.crt.pem", RESCUE, attack=False)
            )
        else:
            cases.append(
                Case("S-01 keyset", "keyset declaration signed with the stolen owner key after the compromise",
                     source / "container", keys, source / "tsa.crt.pem", RESCUE)
            )

    # S-19: the owner's revocation of human-2 is in the keyset; the thief backdates.
    def keyset_with(name: str, revocation: dict) -> pathlib.Path:
        keys = pathlib.Path(shutil.copytree(KEYSET, work / name))
        (keys / "owner-revocation.json").write_bytes(r.canonical_file(revocation))
        return keys

    def thief_container(name: str, records: list[dict], created_at: str) -> pathlib.Path:
        files = r.build_container(records, created_at=created_at, manifest_signers=("human-2",))
        return _write(work / name, files)

    by_org = r.key_revocation(
        "human-2", reason="key-compromise", effective_at=r.T3, signer_name="org-1",
        record_id="owner-revokes-stolen-human-2",
    )
    keys = keyset_with("s19-keys-org", by_org)
    note = r.signed(
        r.note("note-by-the-thief", key_name="human-2", stage="accepted", recorded_at=r.T5), "human-2"
    )

    def revoke_org(at: str) -> dict:
        return r.key_revocation(
            "org-1", reason="other", effective_at=at, signer_name="human-2",
            record_id="thief-revokes-org-1",
        )

    cases.append(Case("S-19 revoker", "backdated revocation of the key that revoked the stolen key",
                      thief_container("s19-revoker", [note, revoke_org(r.T1)], r.T6), keys, None, STRICT))
    cases.append(Case("S-19 revoker control", "the same revocation claiming a later time",
                      thief_container("s19-revoker-control", [note, revoke_org(r.T4)], r.T6), keys, None,
                      STRICT, attack=False))
    cases.append(Case("S-19 control", "no revocation by the thief",
                      thief_container("s19-control", [note], r.T6), keys, None, STRICT, attack=False))

    both = {name: value for name, value in by_org.items() if name != "sigs"}
    both["id"] = "owner-and-key-revoke-stolen-human-2"
    keys = keyset_with("s19-keys-both", r.signed(both, ["org-1", "human-2"]))
    early = r.signed(
        r.note("note-claiming-an-early-time", key_name="human-2", stage="accepted", recorded_at=r.T0),
        "human-2",
    )
    retirement = r.key_revocation(
        "human-2", reason="retired", effective_at=r.T1, signer_name="human-2",
        record_id="thief-retires-the-stolen-key",
    )
    cases.append(Case("S-19 retirement", "backdated retirement of the stolen key by itself",
                      thief_container("s19-retirement", [early, retirement], r.T0), keys, None, STRICT))
    return cases


def run(verifier: list[str], container, keys, trust, *options: str) -> tuple[int, dict | None]:
    command = [*verifier, "container", str(container), "--keys", str(keys)]
    if trust is not None:
        command += ["--tsa-trust", str(trust)]
    completed = subprocess.run([*command, *options], capture_output=True, check=False)
    report = json.loads(completed.stdout) if completed.stdout else None
    return completed.returncode, report


def _signed_verdicts(report: dict) -> list[str]:
    return [report["verdict"], *(entry["verdict"] for entry in report["records"])]


def check_cases(verifier: list[str], cases: list[Case]) -> list[str]:
    problems = []
    for case in cases:
        code, default = run(verifier, case.container, case.keys, case.trust)
        strict_code, strict = run(verifier, case.container, case.keys, case.trust, case.option)
        accepted = code == 0 and default is not None and default["verdict"] == "valid"
        refused = strict_code == 1 and strict is not None and strict["verdict"] not in GOOD
        marked = strict is not None and strict.get("strict_options") == [case.option[2:]]
        print("  %-22s default: %-12s with %s: %-12s %s" % (
            case.name, default and default["verdict"], case.option, strict and strict["verdict"], case.what))
        if accepted != case.attack:
            problems.append("%s: default verdict is not the expected one" % case.name)
        if not refused:
            problems.append("%s: not refused with %s" % (case.name, case.option))
        if not marked or (default is not None and "strict_options" in default):
            problems.append("%s: strict_options is not as specified" % case.name)
    return problems


def sweep(verifier: list[str]) -> list[str]:
    """No verdict gets better with the options; nothing changes where they have no object."""
    problems, count = [], 0
    for case in sorted((VECTORS / "key-lifecycle").iterdir()):
        expected = json.loads((case / "expected.json").read_text(encoding="utf-8"))
        arguments = expected.get("args", [])
        if expected["target"] != "container" or "--previous" in arguments:
            continue
        keys = KEYSET if "@keyset" in arguments else None
        if keys is None:
            continue
        trust = case / "tsa.crt.pem" if (case / "tsa.crt.pem").is_file() else None
        container = case / expected["input"]
        _code, default = run(verifier, container, keys, trust)
        if default is None:
            continue
        count += 1
        records = [json.loads(path.read_bytes()) for path in sorted(container.glob("records/*.json"))] \
            if container.is_dir() else None
        for option in (RESCUE, STRICT):
            _code, strict = run(verifier, container, keys, trust, option)
            if strict is None:
                problems.append("%s: no report with %s" % (case.name, option))
                continue
            if default["verdict"] not in GOOD and strict["verdict"] in GOOD:
                problems.append("%s: %s makes the verdict better" % (case.name, option))
            before = {entry["digest"]: entry["verdict"] for entry in default["records"]}
            for entry in strict["records"]:
                if entry["verdict"] in GOOD and before.get(entry["digest"], "valid") not in GOOD:
                    if option == RESCUE:
                        problems.append("%s: %s makes a record better" % (case.name, option))
            if records is None:
                continue
            kinds = [
                (record.get("kind"), (record.get("body") or {}).get("reason"))
                for record in records if isinstance(record, dict)
            ]
            revocations = [reason for kind, reason in kinds if kind == "weave.key.revoked"]
            untouched = (
                "key-compromise" not in revocations if option == RESCUE else len(revocations) <= 1
            )
            strict.pop("strict_options", None)
            if untouched and strict != default:
                problems.append("%s: %s changes a report it has no object in" % (case.name, option))
    print("  sweep: %d key-lifecycle container cases, 2 options each" % count)
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--verifier", action="append", required=True,
                        help="command of a version 1 verifier; repeatable")
    parser.add_argument("--work-dir", type=pathlib.Path)
    parser.add_argument("--sweep", action="store_true")
    namespace = parser.parse_args(argv)
    work = namespace.work_dir or pathlib.Path(tempfile.mkdtemp(prefix="hyphaweave-demos-"))
    if namespace.work_dir is not None:
        shutil.rmtree(work, ignore_errors=True)
        work.mkdir(parents=True)
    problems: list[str] = []
    try:
        cases = build_cases(work)
        for command in namespace.verifier:
            print(command)
            found = check_cases(command.split(), cases)
            if namespace.sweep:
                found += sweep(command.split())
            problems += ["%s: %s" % (command, problem) for problem in found]
    finally:
        if namespace.work_dir is None:
            shutil.rmtree(work, ignore_errors=True)
    for problem in problems:
        print("PROBLEM " + problem)
    print("RESULT: %s" % ("FAIL" if problems else "PASS"))
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
