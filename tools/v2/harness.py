#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""The case table of ``vectors-v2/`` and the checks every case must pass."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

import tsa
from build import NOW, raw, zip_bytes
from common import MIX, SLH, canon
from oracle import Model


@dataclass
class Input:
    target: str
    data: bytes | None  # record file or zip file
    files: Mapping[str, bytes] | None  # container content, for a directory or a sound zip
    policy: dict[str, Any] | bytes
    context: dict[str, bytes]
    fault: str | None = None  # container defect that the case states (G1, or the work limit)
    policy_file: bytes | None = None  # octets of the policy file when they are not the canonical ones


@dataclass
class Expect:
    """The outcome written by hand from the specification."""

    verdict: str  # or "usage": exit code 2 and no report
    record: str | dict[str, str] | None = None  # the error of the record, or {record id: error}
    container: str = ""  # all container errors
    notices: str = ""  # all notices of the report
    limits: str = ""  # limitations that must be present
    logs: dict[str, str] = field(default_factory=dict)  # test identity -> error, or "seq/epoch"


@dataclass
class Case:
    category: str
    name: str
    description: str
    expect: Expect
    build: Callable[[], Input]
    heavy: bool = False


CASES: list[Case] = []


def add(category: str, name: str, description: str, expect: Expect, build: Callable[[], Input], heavy: bool = False) -> None:
    CASES.append(Case(category, name, description, expect, build, heavy))


def policy(anchors: Any = (), *, tsa_: Any = (), mix: Any = ("approved", None), slh: Any = ("approved", None),
           now: str = NOW, digest_cutoff: str | None = None, version: int = 1) -> dict[str, Any]:
    """``anchors``: root events, or (root event, pinned event).  ``tsa_``: (key, variant, cutoff)."""
    rows = []
    for anchor in anchors:
        first, head = anchor if isinstance(anchor, tuple) else (anchor, None)
        rows.append({"head": head and head.digest, "identity": first.who, "inception": first.root.digest})
    certificates = [
        {"certificate": tsa.sha384(tsa.certificate(kind, variant)), "cutoff": cutoff}
        for kind, variant, cutoff in tsa_
    ]
    return {
        "anchors": sorted(rows, key=lambda a: a["identity"]),
        "digest_cutoff": digest_cutoff,
        "evaluation_time": now,
        "format": "weave-policy/1",
        "suites": {
            MIX: {"cutoff": mix[1], "state": mix[0]},
            SLH: {"cutoff": slh[1], "state": slh[0]},
        },
        "tsa": sorted(certificates, key=lambda c: c["certificate"]),
        "version": version,
    }


def flat(context: Any) -> dict[str, bytes]:
    """Context files from events (their whole log), records and bytes."""
    out: dict[str, bytes] = {}

    def put(data: bytes) -> None:
        if data not in out.values():
            out["%02d.json" % (len(out) + 1)] = data

    for part in context:
        for record in part.log() if hasattr(part, "log") else [part]:
            put(raw(record))
    return out


def on_record(record: Any, anchors: Any = (), context: Any = (), **rules: Any) -> Input:
    given = rules.pop("policy_", None)
    return Input("record", raw(record), None, given or policy(anchors, **rules), flat(context))


def on_dir(files: Mapping[str, bytes], anchors: Any = (), context: Any = (), fault: str | None = None, **rules: Any) -> Input:
    return Input("container", None, files, policy(anchors, **rules), flat(context), fault)


def on_zip(files: Mapping[str, bytes], anchors: Any = (), context: Any = (), fault: str | None = None,
           data: bytes | None = None, zipped: dict[str, Any] | None = None, **rules: Any) -> Input:
    if data is None:
        data = zip_bytes(files.items(), **(zipped or {}))
    return Input("container", data, files, policy(anchors, **rules), flat(context), fault)


def expected_report(item: Input) -> dict[str, Any]:
    model = Model(item.target, item.data, item.files, item.policy, item.context, tsa.FACTS, item.fault)
    return model.report()


def disagreement(case: Case, report: dict[str, Any], names: Callable[[str], str]) -> list[str]:
    """Differences between the hand-written outcome and the derived report."""
    want, out = case.expect, []

    def same(what: str, got: Any, wanted: Any) -> None:
        if got != wanted:
            out.append("%s/%s: %s: derived %s, written %s" % (case.category, case.name, what, got, wanted))

    same("verdict", report["verdict"], want.verdict)
    errors = {r["id"]: r["error"] for r in report["records"] if r["error"]}
    if case.expect.record is None:
        same("record errors", errors, {})
    elif isinstance(want.record, str):
        same("record errors", list(errors.values()), [want.record])
    else:
        same("record errors", errors, want.record)
    box = report["container"] or {"errors": [], "notices": []}
    same("container errors", box["errors"], sorted(want.container.split()))
    notices = set(box["notices"]) | {n for r in report["records"] for n in r["notices"]}
    same("notices", sorted(notices), sorted(want.notices.split()))
    same("missing limitations", sorted(set(want.limits.split()) - set(report["limitations"])), [])
    logs = {}
    for entry in report["identities"]:
        state = entry["error"] or "%d/%d" % (entry["seq"], entry["epoch"])
        logs[names(entry["identity"])] = state
    for name, state in want.logs.items():
        same("log of " + name, logs.get(name), state)
    return out


def input_files(item: Input) -> dict[str, bytes]:
    value = item.policy_file or item.policy
    out = {"policy.json": value if isinstance(value, bytes) else canon(value) + b"\n"}
    if item.target == "record":
        out["record.json"] = item.data
    elif item.data is not None:
        out["container.zip"] = item.data
    else:
        out |= {"container/" + path: data for path, data in item.files.items()}
    return out | {"context/" + name: data for name, data in item.context.items()}
