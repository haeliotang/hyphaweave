#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Demonstrations of the findings S-01, S-19 and S-20 (security/advisories/).

Builds each attack from the public test keys of this repository (the builders
are those of the committed vectors ``key-lifecycle/s01-*``,
``key-lifecycle/s19-*``, ``key-lifecycle/s20-*`` and
``container/previous-signed-by-compromised-key-*``),
runs one or more version 1 verifiers on it, and checks for every case:

* by default, which is version 1.1 of the specification text, the attack is
  refused and the report names the version;
* with ``--spec-version 1.0`` it is accepted. That is what the text of version
  1.0 says, so a verifier that refuses it there does not apply version 1.0;
* with ``--spec-version 1.0`` and the stricter option made for it, where there is
  one (S-01, S-19), it is refused and the report names the option.

Usage:
    python tools/security_demos.py --verifier hyphaweave-verify [--verifier <other>]
                                   [--work-dir DIR] [--sweep]

``--sweep`` also checks, on every committed ``key-lifecycle`` container case
without ``--previous``, that version 1.1 gives the report of version 1.0 with
both stricter options (where no rotation record is involved: the rule of
version 1.1 about rotation material, S-20, has no option), and that under version 1.0 the option
``--no-compromise-rescue`` never makes a verdict better and neither option
changes a report it has no object in.

Exit status: 0 = every expectation holds for every verifier, 1 = otherwise.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import gen_vectors_extra as extra  # noqa: E402  (the builders of the committed cases)

VECTORS = REPO_ROOT / "vectors"
KEYSET = VECTORS / "keys" / "keyset"
RESCUE = "--no-compromise-rescue"
STRICT = "--strict-revocations"
V1_0 = ("--spec-version", "1.0")
GOOD = ("valid", "erased")


class Case:
    def __init__(self, name, what, build, option, keys="keyset", trust=False, previous=False):
        self.name, self.what, self.build, self.option = name, what, build, option
        self.keys, self.trust, self.previous = keys, trust, previous
        self.directory: pathlib.Path | None = None

    def arguments(self) -> list[str]:
        assert self.directory is not None
        keys = KEYSET if self.keys == "@keyset" else self.directory / self.keys
        command = ["container", str(self.directory / "container"), "--keys", str(keys)]
        if self.trust:
            command += ["--tsa-trust", str(self.directory / extra.TSA_CERT_NAME)]
        if self.previous:
            command += ["--previous", str(self.directory / "previous-container")]
        return command


CASES = (
    Case("S-01 signature", "signature of the compromised key replaced by one made after the receipt",
         extra.s01_signature_after_receipt_files, RESCUE, keys="@keyset", trust=True),
    Case("S-01 new content", "content stamped without a key, signed with the stolen key later",
         extra.s01_content_signed_after_receipt_files, RESCUE, trust=True),
    Case("S-01 keyset", "keyset declaration cosigned with the stolen owner key after the compromise",
         extra.s01_keyset_declaration_after_compromise_files, RESCUE, trust=True),
    Case("S-19 revoker", "backdated revocation of the key that revoked the stolen key",
         extra.s19_backdated_revocation_of_revoker_files, STRICT),
    Case("S-19 retirement", "backdated retirement of the stolen key by itself",
         extra.s19_backdated_self_retirement_files, STRICT),
    Case("previous link", "previous manifest signed with the stolen key, claiming an earlier time",
         extra.previous_signed_by_compromised_key_files, None, previous=True),
    Case("S-20 unknown keys", "two keys nobody declared, one rotation record, the new key signs as human",
         lambda: extra._s20_files("key-old"), None),
    Case("S-20 agent", "a declared agent key rotates to an undeclared key that signs as human",
         lambda: extra._s20_files("agent-1"), None),
)


def build_cases(work: pathlib.Path) -> list[Case]:
    for index, case in enumerate(CASES):
        case.directory = work / ("case-%d" % index)
        for name, data in case.build().items():
            (case.directory / name).parent.mkdir(parents=True, exist_ok=True)
            (case.directory / name).write_bytes(data)
    return list(CASES)


def run(verifier: list[str], arguments: list[str], *options: str) -> tuple[int, dict | None]:
    completed = subprocess.run([*verifier, *arguments, *options], capture_output=True, check=False)
    report = json.loads(completed.stdout) if completed.stdout else None
    return completed.returncode, report


def _refused(code: int, report: dict | None) -> bool:
    return code == 1 and report is not None and report["verdict"] not in GOOD


def check_cases(verifier: list[str], cases: list[Case]) -> list[str]:
    problems = []
    for case in cases:
        arguments = case.arguments()
        new_code, new = run(verifier, arguments)
        old_code, old = run(verifier, arguments, *V1_0)
        print("  %-18s version 1.1: %-12s version 1.0: %-12s %s" % (
            case.name, new and new["verdict"], old and old["verdict"], case.what))
        if not _refused(new_code, new):
            problems.append("%s: not refused under version 1.1" % case.name)
        if new is None or new.get("spec_version") != "1.1" or "strict_options" in new:
            problems.append("%s: the report of version 1.1 does not name it as specified" % case.name)
        if not (old_code == 0 and old is not None and old["verdict"] == "valid"):
            problems.append("%s: not accepted under version 1.0, as its text says" % case.name)
        if old is not None and ("spec_version" in old or "strict_options" in old):
            problems.append("%s: the report of version 1.0 has a member it never had" % case.name)
        if case.option is None:
            continue
        strict_code, strict = run(verifier, arguments, *V1_0, case.option)
        if not _refused(strict_code, strict):
            problems.append("%s: not refused under version 1.0 with %s" % (case.name, case.option))
        if strict is None or strict.get("strict_options") != [case.option[2:]]:
            problems.append("%s: strict_options is not as specified" % case.name)
    return problems


def _has_rotation(records: list | None, keys: pathlib.Path) -> bool:
    """A rotation record in the container or the keyset: the S-20 rule may apply."""
    found = list(records or [])
    for path in sorted(keys.glob("*.json")):
        try:
            found.append(json.loads(path.read_bytes()))
        except ValueError:
            continue
    return any(isinstance(record, dict) and record.get("kind") == "weave.key.rotated" for record in found)


def sweep(verifier: list[str]) -> list[str]:
    """Version 1.1 is version 1.0 with both options; an option changes only what it is about."""
    problems, count = [], 0
    for case in sorted((VECTORS / "key-lifecycle").iterdir()):
        expected = json.loads((case / "expected.json").read_text(encoding="utf-8"))
        tokens = expected.get("args", [])
        if expected["target"] != "container" or "--previous" in tokens:
            continue
        if "--keys" not in tokens:
            continue
        keys_token = tokens[tokens.index("--keys") + 1]
        keys = KEYSET if keys_token == "@keyset" else case / keys_token
        arguments = ["container", str(case / expected["input"]), "--keys", str(keys)]
        if "--tsa-trust" in tokens:
            arguments += ["--tsa-trust", str(case / tokens[tokens.index("--tsa-trust") + 1])]
        _code, old = run(verifier, arguments, *V1_0)
        _code, new = run(verifier, arguments)
        _code, both = run(verifier, arguments, *V1_0, RESCUE, STRICT)
        if old is None or new is None or both is None:
            problems.append("%s: no report" % case.name)
            continue
        count += 1
        if new.pop("spec_version", None) != "1.1":
            problems.append("%s: version 1.1 is not named" % case.name)
        if both.pop("strict_options", None) != [RESCUE[2:], STRICT[2:]]:
            problems.append("%s: the two options are not named" % case.name)
        container = case / expected["input"]
        records = [json.loads(path.read_bytes()) for path in sorted(container.glob("records/*.json"))] \
            if container.is_dir() else None
        if new != both and not _has_rotation(records, keys):
            problems.append("%s: version 1.1 differs from version 1.0 with both options" % case.name)
        for option in (RESCUE, STRICT):
            _code, strict = run(verifier, arguments, *V1_0, option)
            if strict is None:
                problems.append("%s: no report with %s" % (case.name, option))
                continue
            before = {entry["digest"]: entry["verdict"] for entry in old["records"]}
            if option == RESCUE:
                if old["verdict"] not in GOOD and strict["verdict"] in GOOD:
                    problems.append("%s: %s makes the verdict better" % (case.name, option))
                for entry in strict["records"]:
                    if entry["verdict"] in GOOD and before.get(entry["digest"], "valid") not in GOOD:
                        problems.append("%s: %s makes a record better" % (case.name, option))
            if records is None or keys != KEYSET:
                continue
            reasons = [
                (record.get("body") or {}).get("reason")
                for record in records
                if isinstance(record, dict) and record.get("kind") == "weave.key.revoked"
            ]
            untouched = "key-compromise" not in reasons if option == RESCUE else len(reasons) <= 1
            strict.pop("strict_options", None)
            if untouched and strict != old:
                problems.append("%s: %s changes a report it has no object in" % (case.name, option))
    print("  sweep: %d key-lifecycle container cases" % count)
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
