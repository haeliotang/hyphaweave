# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Container rules after the gate and the report of §12."""

from __future__ import annotations

from collections import Counter
from typing import Any

from .. import canonical
from . import records
from .codes import ERASED, INVALID, UNVERIFIABLE, VALID, choose, verdict_of
from .container import Container
from .encoding import FORMAT, V1_FORMAT
from .engine import Engine, Outcome, SignatureState
from .evidence import Evidence, evaluate
from .policy import DEPRECATED, Policy
from .records import RecordFile


def _worst(verdicts) -> str:
    found = set(verdicts)
    for verdict in (INVALID, UNVERIFIABLE):
        if verdict in found:
            return verdict
    return VALID


def _quantum(states: list[SignatureState]) -> str:
    return "hybrid" if any(state.suite.quantum == "hybrid" for state in states) else "hash-based"


class _Report:
    """Collects the parts of one report."""

    def __init__(self, policy: Policy, target: str) -> None:
        self.policy = policy
        self.target = target
        self.records: list[dict[str, Any]] = []
        self.states: list[SignatureState] = []
        self.identities: list[dict[str, Any]] = []
        self.container: dict[str, Any] | None = None
        self.limitations = {"L_OFFLINE_CONTEXT"}

    def add_record(
        self,
        record: RecordFile,
        outcome: Outcome,
        engine: Engine | None,
        manifest_states: list[SignatureState],
        listed: dict[str, Any] | None = None,
    ) -> None:
        """One entry of §12.3; ``listed`` is the manifest entry of a container record."""
        value = record.value or {}
        source = listed or {
            "digest": record.digest,
            "file_digest": record.file_digest,
            "id": value.get("id"),
            "kind": value.get("kind"),
        }
        states = outcome.signatures
        authentication, quantum = "none", "none"
        bound, refs = None, []
        if record.well_formed:
            if record.signers:
                if all(state.error is None for state in states):
                    authentication, quantum = "signed", _quantum(states)
            elif engine.authenticated and record.is_target:
                authentication, quantum = "container", _quantum(manifest_states)
            bound = engine.bound(record)
            refs = [
                {"rel": entry["rel"], "state": engine.reference_state(entry["ref"])}
                for entry in value.get("refs", [])
            ]
            self._add_record_limitations(value, outcome)
        self.states.extend(states)
        self.records.append(
            {
                "authentication": authentication,
                "digest": source["digest"],
                "error": outcome.error,
                "evidence": bound.report() if bound is not None else None,
                "file_digest": source["file_digest"],
                "id": source["id"],
                "kind": source["kind"],
                "notices": sorted(outcome.notices),
                "origin": value.get("origin"),
                "quantum": quantum,
                "refs": refs,
                "signatures": [state.report() for state in states],
                "stage": value.get("stage"),
                "verdict": outcome.verdict,
            }
        )

    def _add_record_limitations(self, value: dict[str, Any], outcome: Outcome) -> None:
        if "labels" in value:
            self.limitations.add("L_LABELS_ARE_CLAIMS")
        if value["kind"] == records.SEAL:
            self.limitations.add("L_SEAL_ONLY_BYTES")
        for notice in (
            "N_REVOCATION_IGNORED", "N_CONTAINER_ONLY", "N_LABEL_UNCHECKED", "N_KIND_OPAQUE",
        ):
            if notice in outcome.notices:
                self.limitations.add("L_" + notice[2:])

    def add_identities(self, engine: Engine) -> None:
        """§12.4, over all signature entries of the report."""
        pairs = {
            (state.signer["identity"], state.root): state.source for state in self.states
        }
        for (subject, root), source in sorted(
            pairs.items(), key=lambda item: (item[0][0], item[0][1] or "")
        ):
            log = engine.log(subject, root)
            anchor = self.policy.anchors.get(subject)
            pinned = log.head is not None and anchor is not None and anchor.head == log.head
            if log.error is None and not pinned:
                self.limitations.add("L_IDENTITY_FRESHNESS")
            if log.conflict:
                self.limitations.add("L_IDENTITY_CONFLICT")
            self.identities.append(
                {
                    "conflict": log.conflict,
                    "epoch": log.epoch,
                    "error": log.error,
                    "head": log.head,
                    "identity": subject,
                    "pinned": pinned,
                    "root": root,
                    "seq": log.seq,
                    "source": source,
                }
            )
        if any(state.key_state == "retired" for state in self.states):
            self.limitations.add("L_RETIRED_KEY")

    def finish(self, verdict: str, input_digest: str | None, input_size: int | None) -> bytes:
        counts = Counter(entry["verdict"] for entry in self.records)
        report = {
            "container": self.container,
            "identities": self.identities,
            "input": {"digest": input_digest, "size": input_size},
            "limitations": sorted(self.limitations),
            "policy": self.policy.report(),
            "records": self.records,
            "report_version": "2",
            "spec": FORMAT,
            "summary": {name: counts[name] for name in (ERASED, INVALID, UNVERIFIABLE, VALID)},
            "target": self.target,
            "verdict": verdict,
        }
        return canonical.canonicalize(report) + b"\n"


# ---------------------------------------------------------------------------
# Record target
# ---------------------------------------------------------------------------


def report_record(
    record: RecordFile,
    context: list[RecordFile],
    policy: Policy,
    input_digest: str | None,
    input_size: int | None,
) -> tuple[str, bytes]:
    """``(verdict, report bytes)`` for a record whose steps R1-R5 were run."""
    report = _Report(policy, "record")
    if record.well_formed:
        engine = Engine([record, *context], policy, Evidence())
        record = engine.file(record)
        outcome = engine.judge(record)
        report.add_record(record, outcome, engine, [])
        report.add_identities(engine)
    else:
        outcome = Outcome(verdict_of(record.error), record.error)
        report.add_record(record, outcome, None, [])
    return outcome.verdict, report.finish(outcome.verdict, input_digest, input_size)


# ---------------------------------------------------------------------------
# Container target
# ---------------------------------------------------------------------------


def _container_member(container: Container) -> dict[str, Any]:
    manifest = container.manifest or {}
    return {
        "authenticated": False,
        "created_at": manifest.get("created_at"),
        "errors": [],
        "evidence": None,
        "evidence_digest": container.evidence_digest,
        "manifest_digest": container.manifest_digest,
        "notices": [],
        "origin": manifest.get("origin"),
        "previous_manifest": manifest.get("previous_manifest"),
        "receipts": [],
        "record_count": len(manifest.get("records", [])),
        "signatures": [],
    }


def _erasure_errors(container: Container, judged: list[tuple[RecordFile, Outcome]]) -> set[str]:
    """The container rules of §7.7."""
    errors = set()
    placeholders = [record.value for record, _ in judged if record.is_placeholder]
    named = [value["digest"] for value in placeholders]
    listed = {entry["digest"] for entry in container.manifest["records"]}
    if len(set(named)) != len(named) or listed.intersection(named):
        errors.add("E_ERASE_CONTRADICTION")

    def subject(value: dict[str, Any]) -> tuple:
        origin = value["origin"]
        return origin["project"], origin["instance"], value["id"], value["digest"]

    present = {subject(value) for value in placeholders}
    if any(
        record.kind == records.ERASURE
        and outcome.verdict == VALID
        and subject(record.value["body"]["erased"]) not in present
        for record, outcome in judged
    ):
        errors.add("E_ERASE_PLACEHOLDER")
    return errors


def _has_duplicate_action(judged: list[tuple[RecordFile, Outcome]]) -> bool:
    """``N_IDEMPOTENCY_DUPLICATE`` (§4.2)."""
    seen = set()
    for record, _outcome in judged:
        key = record.value.get("actor", {}).get("idempotency_key")
        if key is None:
            continue
        origin = record.value["origin"]
        action = (origin["project"], origin["instance"], key)
        if action in seen:
            return True
        seen.add(action)
    return False


def _manifest_error(states: list[SignatureState]) -> str | None:
    """At most one code, by the signature rule over the entries (§11.3)."""
    return choose(state.error for state in states)


def _container_notices(
    container: Container,
    policy: Policy,
    states: list[SignatureState],
    judged: list[tuple[RecordFile, Outcome]],
) -> set[str]:
    notices = set()
    if any(state.key_state == "retired" for state in states):
        notices.add("N_KEY_RETIRED")
    if any(policy.suites[state.suite.name].state == DEPRECATED for state in states):
        notices.add("N_SUITE_DEPRECATED")
    if _has_duplicate_action(judged):
        notices.add("N_IDEMPOTENCY_DUPLICATE")
    previous = container.manifest["previous_manifest"]
    if previous is not None and previous["format"] == V1_FORMAT:
        notices.add("N_PREVIOUS_V1")
    return notices


def report_container(
    container: Container, context: list[RecordFile], policy: Policy
) -> tuple[str, bytes]:
    report = _Report(policy, "container")
    member = report.container = _container_member(container)
    identity = container.input_digest, container.input_size
    if container.gate_error is not None:
        member["errors"] = [container.gate_error]
        return INVALID, report.finish(INVALID, *identity)

    evidence = evaluate(container.sets, policy, container.evidence_files())
    errors = set(evidence.errors)
    if container.evidence_set_error:
        errors.add("E_EVIDENCE_SET")
    well_formed = [record for record in container.records if record.well_formed]
    engine = Engine([*well_formed, *context], policy, evidence, container)
    states = engine.manifest_signatures()
    error = _manifest_error(states)
    if error is not None:
        errors.add(error)

    judged = []
    report.states.extend(states)
    for listed, record in zip(container.manifest["records"], container.records):
        if record.well_formed:
            record = engine.file(record)
            outcome = engine.judge(record)
            judged.append((record, outcome))
        else:
            outcome = Outcome(verdict_of(record.error), record.error)
        report.add_record(record, outcome, engine, states, listed)
    errors |= _erasure_errors(container, judged)
    if any(
        records.sensitivity_rank(record.value) == records.RANKS["local-only"]
        for record, _outcome in judged
    ):
        errors.add("E_LABEL_LOCAL_ONLY")

    report.add_identities(engine)
    _add_evidence_limitations(report, container, evidence)
    bound = evidence.manifest_bound
    member.update(
        authenticated=engine.authenticated,
        errors=sorted(errors),
        evidence=bound.report() if bound is not None else None,
        notices=sorted(_container_notices(container, policy, states, judged)),
        receipts=[receipt.report() for receipt in evidence.receipts],
        signatures=[state.report() for state in states],
    )
    verdicts = [entry["verdict"] for entry in report.records]
    verdict = _worst([verdict_of(code) for code in errors] + verdicts)
    return verdict, report.finish(verdict, *identity)


def _add_evidence_limitations(report: _Report, container: Container, evidence: Evidence) -> None:
    for receipt in evidence.receipts:
        if receipt.state == "good" and receipt.quantum == "classical":
            report.limitations.add("L_TS_CLASSICAL")
        if receipt.state in ("unusable", "expired"):
            report.limitations.add("L_TS_NO_EVIDENCE")
    if container.manifest["previous_manifest"] is not None:
        report.limitations.add("L_PREVIOUS_UNVERIFIED")
