# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Evidence sets and evidence bounds (§9)."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, Iterable

from .. import canonical
from . import encoding, receipts, suites
from .codes import V2Error
from .policy import Policy

MAX_RECEIPT_BYTES = 1_048_576
MAX_ACCURACY_US = 86_400 * 1_000_000

GOOD, EXPIRED, UNUSABLE, INVALID = "good", "expired", "unusable", "invalid"
#: From the weakest to the strongest assumption (§9.5).
QUANTUM_ORDER = ("classical", "lattice", "hash-based")


@dataclass
class EvidenceSet:
    """The own set (number 0) or a carried set that is not left out."""

    number: int
    manifest_bytes: bytes
    manifest: dict[str, Any]
    attestation: dict[str, Any]
    #: Every receipt file of the set by number, listed or not.
    receipt_files: dict[int, bytes]


@dataclass
class ReceiptResult:
    set_number: int
    index: int
    hash: str
    state: str = INVALID
    algorithm: str | None = None
    gen_time: str | None = None
    quantum: str | None = None
    #: ``U`` as a TS; ``None`` for an invalid or unusable receipt.
    upper: str | None = None
    #: The evidence status of a good receipt.
    status: str | None = None
    fingerprint: str | None = None

    def report(self) -> dict[str, Any]:
        return {
            "algorithm": self.algorithm,
            "gen_time": self.gen_time,
            "hash": self.hash,
            "index": self.index,
            "quantum": self.quantum,
            "set": self.set_number,
            "state": self.state,
        }


@dataclass(frozen=True)
class Bound:
    """An evidence bound ``B`` with the evidence status of the receipt that gives it."""

    time: str
    quantum: str

    def report(self) -> dict[str, str]:
        return {"bound": self.time, "quantum": self.quantum}


@dataclass
class Evidence:
    """The outcome for all sets of one target."""

    receipts: list[ReceiptResult] = field(default_factory=list)
    errors: set[str] = field(default_factory=set)
    #: The bound of the manifest signatures (own set).
    manifest_bound: Bound | None = None
    by_file: dict[str, Bound] = field(default_factory=dict)

    def bound(self, file_digest: str) -> Bound | None:
        return self.by_file.get(file_digest)


def _evidence_prefix(hash_name: str, files: bytes) -> bytes:
    """The start of the evidence object; WR-CJ puts ``files`` and ``hash`` first."""
    return b'{"files":' + files + b',"hash":"' + hash_name.encode("ascii") + b'",'


def _evidence_rest(manifest_hash: str, receipt_hashes: list[str], signatures: list) -> bytes:
    rest = {"manifest": manifest_hash, "receipts": receipt_hashes, "signatures": signatures}
    return canonical.canonicalize(rest)[1:]


def file_hash(hash_name: str, data: bytes) -> str:
    """``h(x)`` of §9.2."""
    state = hashlib.new(hash_name, encoding.FILE)
    state.update(data)
    return state.hexdigest()


def evidence_digest(manifest_bytes: bytes, signatures: list) -> str:
    """The evidence digest of a container (§9.2)."""
    value = _evidence_prefix("sha384", b"null") + _evidence_rest(
        file_hash("sha384", manifest_bytes), [], signatures
    )
    return encoding.digest(encoding.EVIDENCE, value)


def _imprints(
    evidence_set: EvidenceSet, ordered: list[bytes], files: "Iterable[tuple[str, str]] | None"
) -> list[bytes | None]:
    """The expected message imprint of every listed receipt, in order.

    ``None``, which no receipt matches, for a ``sha512`` receipt without ``files`` (§9.2).
    """
    signatures = evidence_set.attestation["signatures"]
    states: dict[str, Any] = {}
    manifest_hashes: dict[str, str] = {}
    receipt_hashes: dict[str, list[str]] = {"sha384": [], "sha512": []}
    result: list[bytes | None] = []
    listed = [entry["hash"] for entry in evidence_set.attestation["timestamps"]]
    for position, name in enumerate(listed):
        if name == "sha512" and files is None:
            result.append(None)
            continue
        if name not in states:
            listing = b"null"
            if name == "sha512":
                listing = canonical.canonicalize(
                    [{"digest": digest, "path": path} for path, digest in sorted(files)]
                )
            # The listing can be large: its hash state is computed once.
            states[name] = hashlib.new(name, encoding.EVIDENCE + _evidence_prefix(name, listing))
            manifest_hashes[name] = file_hash(name, evidence_set.manifest_bytes)
        known = receipt_hashes[name]
        for data in ordered[len(known) : position]:
            known.append(file_hash(name, data))
        state = states[name].copy()
        state.update(_evidence_rest(manifest_hashes[name], known, signatures))
        result.append(state.digest())
    return result


def _files_match(evidence_set: EvidenceSet) -> bool:
    """The file checks of §9.4 that come before any receipt is decoded."""
    listed = evidence_set.attestation["timestamps"]
    if set(evidence_set.receipt_files) != set(range(1, len(listed) + 1)):
        return False
    return all(
        len(evidence_set.receipt_files[index]) <= MAX_RECEIPT_BYTES
        and encoding.digest(encoding.FILE, evidence_set.receipt_files[index]) == entry["digest"]
        for index, entry in enumerate(listed, 1)
    )


def _check_set(
    evidence_set: EvidenceSet, policy: Policy, files, errors: set[str]
) -> list[ReceiptResult]:
    listed = evidence_set.attestation["timestamps"]
    results = [
        ReceiptResult(evidence_set.number, index, entry["hash"])
        for index, entry in enumerate(listed, 1)
    ]
    if not _files_match(evidence_set):
        errors.add("E_TS_FILE")
        return results
    ordered = [evidence_set.receipt_files[result.index] for result in results]
    for result, data, imprint in zip(results, ordered, _imprints(evidence_set, ordered, files)):
        receipt = receipts.check_receipt(data, result.hash, imprint)
        if isinstance(receipt, V2Error):
            errors.add(receipt.code)
            continue
        result.algorithm = receipt.algorithm
        result.gen_time = encoding.ms_to_ts(receipt.gen_ms)
        result.quantum = suites.tsa_quantum(receipt.algorithm)
        result.fingerprint = receipt.fingerprint
        if (
            receipt.accuracy_us > MAX_ACCURACY_US
            or receipt.upper_ms >= encoding.END_OF_TIME_MS
            or receipt.fingerprint not in policy.tsa
        ):
            result.state = UNUSABLE
        else:
            result.state = EXPIRED  # until _judge finds it good
            result.upper = encoding.ms_to_ts(receipt.upper_ms)
    return results


def _judge(results: list[ReceiptResult], policy: Policy, own: list[ReceiptResult]) -> None:
    """Good receipts and their evidence status, from the last to the first (§9.5).

    ``own`` is the already judged own set for a carried set, else empty.
    """
    renewals = [r for r in own if r.state == GOOD and r.hash == "sha512"]
    for result in reversed(results):
        if result.state != EXPIRED:
            continue
        limits = [policy.tsa[result.fingerprint]]
        if result.hash == "sha384":
            limits.append(policy.digest_cutoff)
        limits = [limit for limit in limits if limit is not None]
        limit = min(limits) if limits else None
        in_time = limit is None or policy.evaluation_time < limit
        renewing = [] if limit is None else [r for r in renewals if r.upper <= limit]
        if not in_time and not renewing:
            continue
        result.state = GOOD
        result.status = result.quantum
        if not in_time:
            strongest = max((r.status for r in renewing), key=QUANTUM_ORDER.index)
            result.status = min(result.quantum, strongest, key=QUANTUM_ORDER.index)
        renewals.append(result)


def _earliest(results: list[ReceiptResult]) -> Bound | None:
    good = [r for r in results if r.state == GOOD]
    if not good:
        return None
    best = min(good, key=lambda r: (r.upper, r.index))
    return Bound(best.upper, best.status)


def evaluate(sets: list[EvidenceSet], policy: Policy, files) -> Evidence:
    """Judge all sets; ``sets[0]`` is the own set.

    ``files`` gives ``(path, sha512 file hash)`` of every container file that
    is not below ``signatures/``, or is ``None`` when one is above its limit.
    """
    evidence = Evidence()
    own: list[ReceiptResult] = []
    for evidence_set in sets:
        results = _check_set(
            evidence_set, policy, files if evidence_set.number == 0 else None, evidence.errors
        )
        _judge(results, policy, own)
        bound = _earliest(results)
        if evidence_set.number == 0:
            own = results
            evidence.manifest_bound = bound
        evidence.receipts.extend(results)
        if bound is None:
            continue
        for entry in evidence_set.manifest["records"]:
            current = evidence.by_file.get(entry["file_digest"])
            # Sets come in order, so an equal bound stays with the lower set.
            if current is None or bound.time < current.time:
                evidence.by_file[entry["file_digest"]] = bound
    if any(
        r.gen_time is not None and r.state != UNUSABLE and r.gen_time > policy.evaluation_time
        for r in evidence.receipts
    ):
        evidence.errors.add("E_TIME_STALE")
    if policy.digest_expired and not any(
        r.state == GOOD and r.hash == "sha512" and r.upper <= policy.digest_cutoff for r in own
    ):
        evidence.errors.add("E_DIGEST_CUTOFF")
    return evidence
