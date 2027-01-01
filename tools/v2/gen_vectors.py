#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Generate the ``weave-record/2`` conformance vectors in ``vectors-v2/``.

    python tools/v2/gen_vectors.py            write all cases
    python tools/v2/gen_vectors.py --check    compare with the files on disk, write nothing
    python tools/v2/gen_vectors.py --only x   write only the cases whose id contains x

Every report is derived from the specification by ``oracle.py`` and compared
with the outcome written by hand in the case table; a difference stops the
run.  No verifier is imported.  The output is deterministic.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import cases_attack  # noqa: E402
import cases_core  # noqa: E402
import cases_more  # noqa: E402
from build import identity  # noqa: E402
from common import ROOT, canon, registry  # noqa: E402
from harness import CASES, Case, disagreement, expected_report, input_files  # noqa: E402

OUT = ROOT / "vectors-v2"
KEEP = {"external", "README.md", "index.json"}
SIZE_LIMIT = 40_000_000

# Codes that no case has, with the reason.  The generator fails when this list is wrong.
NOT_COVERED: dict[str, str] = {}

# Attack classes of ADR 0001 and section 13.2, by case id.
ATTACKS = {
    "stripping": "signature/stripped-* signature/ml-dsa-zeroed signature/ed25519-zeroed signature/cosigner-removed "
    "signature/signatures-removed envelope/missing-signers container/manifest-signers-empty "
    "container/manifest-signature-removed container/manifest-signature-stripped",
    "downgrade": "envelope/format-v1 envelope/genuine-v1-record container/genuine-v1-container "
    "container/manifest-v1-format policy/deprecated-cutoff-past policy/prohibited identity/rotation-to-other-suite "
    "identity/recovery-to-slh-dsa-planned",
    "algorithm-confusion": "signature/suite-* signature/unknown-suite-beside-good signature/ml-dsa-empty-context "
    "signature/components-over-m signature/rfc-context identity/recovery-empty-context identity/body-unknown-suite "
    "signature/ed25519-* identity/ed25519-key-* evidence/mixed-hashes evidence/ml-dsa-context "
    "evidence/ml-dsa-named-slh-dsa evidence/slh-dsa-*",
    "cross-protocol-replay": "signature/replay-* signature/mixed-components container/manifest-replays-record-signature "
    "signature/manifest-key-signs-record container/record-key-signs-manifest",
    "fork": "identity/fork* identity/two-recoveries*",
    "stolen-control-key": "identity/fork identity/rotation-changes-recovery identity/recovery-by-control-key "
    "identity/recovery-beats-* identity/thief-record-after-recovery identity/rotation-in-closed-epoch",
    "recovery-precedence": "identity/recovery-beats-* identity/superseded-event identity/recovery-against-pin "
    "identity/forged-rotation-after-failure",
    "reused-recovery-key": "identity/two-recoveries* identity/recovery-key-reused-later identity/recovery-reuses-commitment "
    "identity/recovery-commits-to-used-key",
    "pin-rollback": "identity/rollback-*",
    "backdating": "policy/deprecated-backdated identity/key-compromised-backdated grant/expired-backdated evidence/time-claim",
    "s-01-sign-after-timestamp": "evidence/s-01-* evidence/carried-other-signature",
    "revocation-bypass": "grant/revocation-* grant/revoked grant/delegated-*revoked* consent/revo* "
    "evidence/grant-revoked-late-evidence evidence/chain-revoked-above-stamped-grant evidence/revocation-* "
    "container/revocation-second-signer",
    "second-signer-of-revocation": "grant/revocation-two-signers consent/revocation-two-signers "
    "container/revocation-second-signer",
    "hidden-consent": "consent/revoked-hidden-consent",
    "v1-seal": "seal/*",
    "v1-predecessor": "container/previous-v1*",
}

NAMES = "alice bob acme bot sub cron ann erin eve".split()
EXIT = {"valid": 0, "erased": 0, "invalid": 1, "unverifiable": 1, "usage": 2}


def names(value: str) -> str:
    return next((n for n in NAMES if identity(n) == value), value)


def describe(case: Case, item: Any) -> dict[str, Any]:
    name = case.category + "/" + case.name
    out = {
        "attacks": [a for a, ids in ATTACKS.items() if any(fnmatch.fnmatchcase(name, i) for i in ids.split())],
        "category": case.category,
        "context": "context" if item.context else None,
        "description": case.description,
        "exit_code": EXIT[case.expect.verdict],
        "id": name,
        "input": (
            "record.json" if item.target == "record" else "container" if item.data is None else "container.zip"
        ),
        "policy": "policy.json",
        "target": item.target,
        "verdict": None if case.expect.verdict == "usage" else case.expect.verdict,
    }
    return out | ({"heavy": True} if case.heavy else {})


def validators() -> Any:
    """Check reports against ``schemas/v2/report.json``, a second statement of the shape."""
    from jsonschema import Draft202012Validator
    from referencing import Registry, Resource

    folder = ROOT / "schemas" / "v2"
    store = [json.loads(p.read_text()) for p in sorted(folder.glob("*.json"))]
    known = Registry().with_resources([(s["$id"], Resource.from_contents(s)) for s in store])
    report = next(s for s in store if s["$id"].endswith("/report.json"))
    policy = next(s for s in store if s["$id"].endswith("/policy.json"))
    return Draft202012Validator(report, registry=known), Draft202012Validator(policy, registry=known)


def codes(report: dict[str, Any]) -> set[str]:
    out = set(report["limitations"])
    box = report["container"]
    if box:
        out |= set(box["errors"]) | set(box["notices"]) | {s["error"] for s in box["signatures"]}
    for r in report["records"]:
        out |= {r["error"], *r["notices"]} | {s["error"] for s in r["signatures"]}
    return out - {None}


def primary(report: dict[str, Any]) -> set[str]:
    """Codes that decide something: not only the state of one signature."""
    box = report["container"] or {"errors": [], "notices": []}
    out = set(report["limitations"]) | set(box["errors"]) | set(box["notices"])
    for r in report["records"]:
        out |= {r["error"], *r["notices"]}
    return out - {None}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--only", default="")
    args = parser.parse_args()
    cases_core.register()
    cases_more.register()
    cases_attack.register()
    chosen = [c for c in CASES if args.only in c.category + "/" + c.name]
    if len({(c.category, c.name) for c in CASES}) != len(CASES):
        raise SystemExit("two cases have one name")
    report_schema, policy_schema = validators()
    problems: list[str] = []
    seen: set[str] = set()
    index, total, expected_paths = [], 0, set()
    for case in chosen:
        place = OUT / case.category / case.name
        cases_more.CURRENT = place
        item = case.build()
        files = input_files(item)
        files["case.json"] = (json.dumps(describe(case, item), indent=2, sort_keys=True) + "\n").encode()
        if case.expect.verdict != "usage":
            report = expected_report(item)
            problems += disagreement(case, report, names)
            problems += [
                "%s: report schema: %s" % (case.name, e.message[:200]) for e in report_schema.iter_errors(report)
            ]
            problems += [
                "%s: policy schema: %s" % (case.name, e.message[:200]) for e in policy_schema.iter_errors(item.policy)
            ]
            seen |= primary(report)
            files["expected.json"] = canon(report) + b"\n"
        usage = case.expect.verdict == "usage"
        index.append(describe(case, item) | {"codes": [] if usage else sorted(codes(report))})
        for name, data in files.items():
            path = place / name
            expected_paths.add(path)
            total += len(data)
            if args.check:
                if not path.is_file() or path.read_bytes() != data:
                    problems.append("differs: %s" % path.relative_to(ROOT))
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
    if not args.only:
        listing = (json.dumps({"cases": index}, indent=1, sort_keys=True) + "\n").encode()
        path = OUT / "index.json"
        if args.check:
            if not path.is_file() or path.read_bytes() != listing:
                problems.append("differs: vectors-v2/index.json")
        else:
            path.write_bytes(listing)
        for path in sorted(OUT.rglob("*")):
            top = path.relative_to(OUT).parts[0]
            if path.is_file() and top not in KEEP and path not in expected_paths:
                if args.check:
                    problems.append("not generated: %s" % path.relative_to(ROOT))
                else:
                    path.unlink()
        missing = set(registry()) - seen
        for code in sorted(missing ^ set(NOT_COVERED)):
            problems.append("coverage: %s is %s" % (code, "not covered" if code in missing else "covered but excused"))
        if total > SIZE_LIMIT:
            problems.append("the vectors have %d octets" % total)
    known = [c.category + "/" + c.name for c in CASES]
    for ids in ATTACKS.values():
        problems += ["no case matches " + i for i in ids.split() if not fnmatch.filter(known, i)]
    if any(name.startswith("hyphaweave_verify") for name in sys.modules):
        problems.append("a verifier was imported")
    for problem in problems:
        print("FAIL " + problem)
    count: dict[str, int] = {}
    for case in chosen:
        count[case.category] = count.get(case.category, 0) + 1
    print(" ".join("%s=%d" % pair for pair in count.items()))
    for attack in ATTACKS if not args.only else ():
        print("  attack class %-26s %d cases" % (attack, sum(attack in c["attacks"] for c in index)))
    print("%d cases, %d octets, %d problems" % (len(chosen), total, len(problems)))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
