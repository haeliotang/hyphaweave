# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Conformance-vector runner (spec §14.10 and §16).

Every case directory contains an ``expected.json`` describing the target, the
input, optional CLI-style arguments and the expected result. This runner
executes each case in-process (no shelling out) and compares:

* ``verdict`` exactly;
* ``errors`` as a set against the aggregated errors (container errors plus every
  record's errors);
* ``notices`` expected subset of the aggregated notices;
* ``expected_digest`` against the record digest (a record target is one record;
  a container case succeeds if any listed record carries that digest);
* ``expected_resolution`` against the record's ``refs[].state`` in order (a
  standalone erased placeholder uses its ``attestation.state``);
* ``expected_container`` as a recursive subset of ``report.container``;
* ``expected_input`` as a recursive subset of the report's top-level ``input``
  object (``null`` matches only ``null``);
* ``limitations`` as the exact sorted limitation-identifier array of §14.9;
* ``notices_absent`` names notice codes that MUST NOT appear anywhere in the
  aggregated report (container plus every record);
* ``records`` as per-record matches by ``id``: ``verdict`` and ``errors`` are
  exact, every other listed member is a recursive subset (F17).

Argument tokens follow the contract: ``@keyset`` is the suite's
``keys/keyset`` directory, ``@case`` is the case directory, anything else is a
path relative to the case directory.

A run has two phases per case (spec §14.8 [P7], ``vectors/README.md`` Runner
checks). The definition phase reads ``expected.json`` (strict UTF-8, no byte
order mark, the §1.9 syntax rules including duplicate member names), checks
its members, and opens the operator inputs its ``args`` name and the case
input. A case that fails there cannot be run: the run stops with a usage error
(exit code 2, no report), as it does when the suite holds no case. The
verification phase then verifies the input and compares the conclusion. A
:class:`WeaveError` or :class:`ValueError` raised while doing so is a defect of
this implementation and is recorded as a mismatch of that case. A
:class:`UsageError` or :class:`OSError` raised there still ends the run with a
usage error (exit code 2, no report), and an exception of any other type is not
caught: it ends the run with a traceback on stderr, no report and exit code 1.

The runner is deterministic: cases are executed in sorted order and the result
objects never contain absolute paths, the clock or environment values.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any

from . import canonical
from . import container as container_module
from . import operator_input
from . import report as report_module
from . import rules
from . import verifier
from .errors import CheckSkipper, UsageError, WeaveError
from .timestamps import load_trust_anchor_file
from .report import (
    LIMITATION_OFFLINE_CONTEXT,
    limitation_list,
    record_verdict,
)

TARGETS = ("record", "container")


# ---------------------------------------------------------------------------
# Suite discovery
# ---------------------------------------------------------------------------


def _discover_cases(root: Path) -> list[Path]:
    """Discover cases in the documented ``<category>/<case-id>`` layout.

    Exactly two levels below the given root, so a source suite and a frozen
    suite rooted at ``vectors/frozen/v1.0`` never overlap:
    ``root/<category>/<case-id>/expected.json``.
    """
    cases = [path.parent for path in root.glob("*/*/expected.json") if path.is_file()]
    return sorted(cases, key=lambda path: path.as_posix())


def _find_suite_root(case_dir: Path) -> Path | None:
    candidates = [case_dir, *case_dir.parents]
    for candidate in candidates:
        if (candidate / "keys" / "keyset").is_dir():
            return candidate
    return None


_REQUIRED_STRINGS = ("id", "target", "input", "verdict")
_OPTIONAL_STRING_LISTS = ("notices", "limitations", "notices_absent", "expected_resolution")


def _is_string_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _parse_expected(expected_bytes: bytes, case_dir: Path) -> dict[str, Any]:
    """Definition phase: parse one ``expected.json`` and apply the Runner checks.

    Every failure is a :class:`UsageError`: the case cannot be run (§14.8).
    """
    if expected_bytes.startswith(b"\xef\xbb\xbf"):
        raise UsageError("%s: expected.json starts with a byte order mark" % case_dir)
    try:
        text = expected_bytes.decode("utf-8")
    except UnicodeDecodeError as error:
        raise UsageError("%s: expected.json is not UTF-8" % case_dir) from error
    try:
        expected = canonical.parse_text(text, require_object=True)
    except WeaveError as error:
        raise UsageError(
            "%s: expected.json is not a JSON object (%s)" % (case_dir, error.code)
        ) from error
    for name in _REQUIRED_STRINGS:
        value = expected.get(name)
        if not isinstance(value, str) or not value:
            raise UsageError(
                '%s: expected.json: "%s" must be a non-empty string' % (case_dir, name)
            )
    if expected["target"] not in TARGETS:
        raise UsageError(
            '%s: expected.json: unsupported target "%s"' % (case_dir, expected["target"])
        )
    if not _is_string_list(expected.get("errors")):
        raise UsageError(
            '%s: expected.json: "errors" must be an array of strings' % (case_dir,)
        )
    for name in _OPTIONAL_STRING_LISTS:
        if name in expected and not _is_string_list(expected[name]):
            raise UsageError(
                '%s: expected.json: "%s" must be an array of strings' % (case_dir, name)
            )
    if "expected_digest" in expected and not isinstance(expected["expected_digest"], str):
        raise UsageError(
            '%s: expected.json: "expected_digest" must be a string' % (case_dir,)
        )
    if "records" in expected:
        records = expected["records"]
        if not isinstance(records, list) or not all(isinstance(item, dict) for item in records):
            raise UsageError(
                '%s: expected.json: "records" must be an array of objects' % (case_dir,)
            )
        for item in records:
            if "errors" in item and not _is_string_list(item["errors"]):
                raise UsageError(
                    '%s: expected.json: "errors" of a "records" entry must be an array '
                    "of strings" % (case_dir,)
                )
    return expected


# ---------------------------------------------------------------------------
# Case execution
# ---------------------------------------------------------------------------


def _resolve_token(token: str, case_dir: Path, suite_root: Path | None) -> Path:
    if token == "@keyset":
        if suite_root is None:
            raise UsageError("vector suite has no keys/keyset directory")
        return suite_root / "keys" / "keyset"
    if token == "@case":
        return case_dir
    if token.startswith("@"):
        raise UsageError("unknown argument token %r" % token)
    path = Path(token)
    if path.is_absolute():
        return path
    return case_dir / token


class _CaseArguments:
    __slots__ = ("keys", "tsa_trust", "previous", "spec_version")

    def __init__(self) -> None:
        self.spec_version: str | None = None
        self.keys: Path | None = None
        self.tsa_trust: Path | None = None
        self.previous: Path | None = None


def _parse_case_arguments(
    arguments: Any, case_dir: Path, suite_root: Path | None
) -> _CaseArguments:
    resolved = _CaseArguments()
    if arguments is None:
        return resolved
    if not _is_string_list(arguments):
        raise UsageError('%s: expected.json: "args" must be an array of strings' % case_dir)
    index = 0
    while index < len(arguments):
        token = arguments[index]
        if token in ("--keys", "--tsa-trust", "--previous"):
            if index + 1 >= len(arguments):
                raise UsageError("%s: %s needs a value" % (case_dir, token))
            path = _resolve_token(arguments[index + 1], case_dir, suite_root)
            if token == "--keys":
                resolved.keys = path
            elif token == "--tsa-trust":
                resolved.tsa_trust = path
            else:
                resolved.previous = path
            index += 2
        elif token == "--spec-version":
            # Version 1.1, §14.10: a case whose conclusion depends on the version
            # of the text names it; the others are run under the command's.
            if index + 1 >= len(arguments) or arguments[index + 1] not in rules.SPEC_VERSIONS:
                raise UsageError("%s: --spec-version needs 1.0 or 1.1" % case_dir)
            resolved.spec_version = arguments[index + 1]
            index += 2
        elif token == "--json":
            index += 1
        else:
            raise UsageError('%s: unsupported args token "%s"' % (case_dir, token))
    return resolved


_KEYSET_CACHE: dict[str, tuple[list[verifier.LoadedRecord], list[verifier.RecordView]]] = {}


def _load_keyset(case_arguments: _CaseArguments) -> tuple[list[verifier.LoadedRecord], list[verifier.RecordView]]:
    """Load and verify a keyset directory once per process (deterministic cache)."""
    if case_arguments.keys is None:
        return [], []
    cache_key = str(case_arguments.keys)
    cached = _KEYSET_CACHE.get(cache_key)
    if cached is not None:
        return cached
    loaded = verifier.load_keyset_directory(case_arguments.keys)
    views = verifier.verify_record_set(loaded)
    _KEYSET_CACHE[cache_key] = (loaded, views)
    return loaded, views


class _CaseDefinition:
    """A case that passed the definition phase, with its operator inputs open."""

    __slots__ = (
        "case_id",
        "target",
        "expected",
        "input_path",
        "record_bytes",
        "keyset_loaded",
        "keyset_views",
        "tsa_trust",
        "previous",
        "spec_version",
    )

    def __init__(self) -> None:
        self.case_id = ""
        self.target = ""
        self.expected: dict[str, Any] = {}
        self.input_path = Path()
        self.record_bytes = b""
        self.keyset_loaded: list[verifier.LoadedRecord] = []
        self.keyset_views: list[verifier.RecordView] = []
        self.tsa_trust: bytes | None = None
        self.previous: Path | None = None
        self.spec_version: str | None = None


def _open_case_input(definition: _CaseDefinition) -> None:
    """§14.1 W4: the case input is read or opened before the case runs."""
    path = definition.input_path
    if definition.target == "record":
        operator_input.path_kind(path, "input", allowed=(operator_input.FILE,))
        try:
            definition.record_bytes = path.read_bytes()
        except OSError as error:
            raise UsageError(
                "input %s cannot be read: %s" % (path, error.strerror or error)
            ) from error
        return
    kind = operator_input.path_kind(
        path, "input", allowed=(operator_input.DIRECTORY, operator_input.FILE)
    )
    try:
        if kind == operator_input.DIRECTORY:
            with os.scandir(path) as listing:
                next(iter(listing), None)
        else:
            with path.open("rb"):
                pass
    except OSError as error:
        raise UsageError(
            "input %s cannot be opened: %s" % (path, error.strerror or error)
        ) from error


def _define_case(
    case_dir: Path,
    expected: dict[str, Any],
    suite_root: Path | None,
    default_tsa_trust: bytes | None,
) -> _CaseDefinition:
    """Definition phase after the Runner checks: resolve and open every input."""
    definition = _CaseDefinition()
    definition.case_id = expected["id"]
    definition.target = expected["target"]
    definition.expected = expected
    case_arguments = _parse_case_arguments(expected.get("args"), case_dir, suite_root)
    definition.keyset_loaded, definition.keyset_views = _load_keyset(case_arguments)
    definition.spec_version = case_arguments.spec_version
    definition.tsa_trust = default_tsa_trust
    if case_arguments.tsa_trust is not None:
        definition.tsa_trust = load_trust_anchor_file(case_arguments.tsa_trust)
    if case_arguments.previous is not None:
        container_module._check_previous_path(case_arguments.previous)
        definition.previous = case_arguments.previous
    definition.input_path = case_dir / expected["input"]
    _open_case_input(definition)
    return definition


def _run_case(definition: _CaseDefinition, skipper: CheckSkipper) -> dict[str, Any]:
    """Verification phase: verify the input and compare the conclusion."""
    if definition.spec_version is None:
        return _run_case_in_version(definition, skipper)
    token = rules.SPEC_VERSION.set(definition.spec_version)
    try:
        return _run_case_in_version(definition, skipper)
    finally:
        rules.SPEC_VERSION.reset(token)


def _run_case_in_version(definition: _CaseDefinition, skipper: CheckSkipper) -> dict[str, Any]:
    if definition.target == "record":
        actual = _run_record_case(definition.record_bytes, definition.keyset_loaded, skipper)
    else:
        verification = container_module.verify_container(
            definition.input_path,
            keyset_records=definition.keyset_loaded,
            keyset_views=definition.keyset_views,
            tsa_trust=definition.tsa_trust,
            previous_container=definition.previous,
            skipper=skipper,
        )
        actual = _actual_from_container_report(verification.report)
    mismatches = _compare(definition.expected, actual, definition.target)
    return {
        "id": definition.case_id,
        "mismatches": mismatches,
        "ok": not mismatches,
        "verdict": actual["verdict"],
    }


def _run_record_case(
    raw: bytes,
    keyset_loaded: list[verifier.LoadedRecord],
    skipper: CheckSkipper,
) -> dict[str, Any]:
    input_identity = {
        "sha256": "sha256:" + hashlib.sha256(raw).hexdigest(),
        "size": len(raw),
    }
    try:
        loaded = verifier.load_record_bytes(raw, source="record")
    except WeaveError as error:
        filtered = [code for code in [error.code] if not skipper.skip_error(code)]
        entry = report_module.record_entry(
            digest=None,
            record_id=None,
            kind=None,
            stage=None,
            origin=None,
            kind_known=None,
            verdict=record_verdict(filtered) if filtered else "valid",
            errors=filtered,
            notices=[],
            refs=[],
            sigs=[],
        )
        return {
            "verdict": entry["verdict"],
            "errors": entry["errors"],
            "notices": [],
            "records": [entry],
            "limitations": [LIMITATION_OFFLINE_CONTEXT],
            "input": input_identity,
        }
    target_view, _ = verifier.verify_single_record(loaded, keyset_loaded, verified_timestamps=())
    entry = container_module._record_report_entry(target_view)
    filtered_errors = [code for code in entry["errors"] if not skipper.skip_error(code)]
    entry["errors"] = sorted(set(filtered_errors))
    if target_view.placeholder is None:
        entry["verdict"] = record_verdict(filtered_errors)
    limitations = [
        LIMITATION_OFFLINE_CONTEXT,
        *report_module.record_limitations(
            notices=target_view.notices,
            verdict=entry["verdict"],
            kind_known=(
                target_view.envelope.kind_known
                if target_view.envelope is not None
                else False
            ),
            # S2-FIX3 F78 (§14.9): the record as parsed, as for a container.
            placeholder=verifier.erase.looks_like_placeholder(target_view.loaded.value),
            has_labels=(
                isinstance(target_view.loaded.value, dict)
                and "labels" in target_view.loaded.value
            ),
            standalone=True,
        ),
    ]
    return {
        "verdict": entry["verdict"],
        "errors": entry["errors"],
        "notices": entry["notices"],
        "records": [entry],
        "limitations": limitation_list(limitations),
        "input": input_identity,
    }


def _actual_from_container_report(report: dict[str, Any]) -> dict[str, Any]:
    container = report.get("container", {})
    errors: set[str] = set(container.get("errors", []))
    notices: set[str] = set(container.get("notices", []))
    records = report.get("records", [])
    for entry in records:
        errors.update(entry.get("errors", []))
        notices.update(entry.get("notices", []))
    return {
        "verdict": report["verdict"],
        "errors": sorted(errors),
        "notices": sorted(notices),
        "records": records,
        "container": container,
        "limitations": list(report.get("limitations", ())),
        "input": dict(report.get("input", {})),
    }


# ---------------------------------------------------------------------------
# Comparison
# ---------------------------------------------------------------------------


def _recursive_subset(expected: Any, actual: Any) -> bool:
    if isinstance(expected, dict):
        if not isinstance(actual, dict):
            return False
        for key, expected_value in expected.items():
            if key not in actual:
                return False
            if not _recursive_subset(expected_value, actual[key]):
                return False
        return True
    if isinstance(expected, list):
        if not isinstance(actual, list) or len(expected) != len(actual):
            return False
        return all(
            _recursive_subset(expected_item, actual_item)
            for expected_item, actual_item in zip(expected, actual)
        )
    return expected == actual


def _resolution_states(actual: dict[str, Any], target: str, records: list[dict[str, Any]]) -> list[str]:
    if target == "record":
        if not records:
            return []
        entry = records[0]
        if entry.get("attestation") is not None and not entry.get("refs"):
            return [entry["attestation"]["state"]]
        return [item["state"] for item in entry.get("refs", [])]
    states: list[str] = []
    for entry in records:
        states.extend(item["state"] for item in entry.get("refs", []))
        if entry.get("attestation") is not None and not entry.get("refs"):
            states.append(entry["attestation"]["state"])
    return states


def _compare(expected: dict[str, Any], actual: dict[str, Any], target: str) -> list[str]:
    mismatches: list[str] = []
    expected_verdict = expected.get("verdict")
    if expected_verdict != actual["verdict"]:
        mismatches.append(
            "verdict: expected %r, got %r" % (expected_verdict, actual["verdict"])
        )
    expected_errors = set(expected.get("errors", []))
    actual_errors = set(actual["errors"])
    if expected_errors != actual_errors:
        mismatches.append(
            "errors: expected %s, got %s"
            % (sorted(expected_errors), sorted(actual_errors))
        )
    expected_notices = set(expected.get("notices", []))
    if not expected_notices <= set(actual["notices"]):
        mismatches.append(
            "notices: expected subset %s, got %s"
            % (sorted(expected_notices), sorted(actual["notices"]))
        )
    absent_notices = set(expected.get("notices_absent", []))
    if absent_notices & set(actual["notices"]):
        mismatches.append(
            "notices_absent: forbidden notices present %s"
            % (sorted(absent_notices & set(actual["notices"])),)
        )
    if "limitations" in expected:
        expected_limitations = expected["limitations"]
        if not isinstance(expected_limitations, list) or limitation_list(
            expected_limitations
        ) != list(actual["limitations"]):
            mismatches.append(
                "limitations: expected %r, got %r"
                % (expected_limitations, actual["limitations"])
            )
    if "expected_input" in expected:
        if not _recursive_subset(expected["expected_input"], actual.get("input")):
            mismatches.append(
                "expected_input: expected subset %r, got %r"
                % (expected["expected_input"], actual.get("input"))
            )
    if "expected_digest" in expected:
        expected_digest = expected["expected_digest"]
        records = actual["records"]
        if target == "record":
            got = records[0].get("digest") if records else None
            matched = got == expected_digest
        else:
            matched = any(entry.get("digest") == expected_digest for entry in records)
        if not matched:
            mismatches.append(
                "expected_digest: expected %r, got %r"
                % (expected_digest, [entry.get("digest") for entry in records])
            )
    if "expected_resolution" in expected:
        expected_resolution = list(expected["expected_resolution"])
        states = _resolution_states(actual, target, actual["records"])
        if len(expected_resolution) > len(states) or states[: len(expected_resolution)] != expected_resolution:
            mismatches.append(
                "expected_resolution: expected %s, got %s"
                % (expected_resolution, states)
            )
    if "expected_container" in expected:
        if not _recursive_subset(expected["expected_container"], actual.get("container")):
            mismatches.append("expected_container: subset mismatch")
    if "records" in expected and expected["records"] == []:
        # An explicit empty array asserts that the report lists no record
        # entries at all (for example a container that stopped at the records
        # listing); "" would silently pass and is not a valid expectation shape.
        if actual["records"]:
            mismatches.append(
                "records: expected no record entries, got %d"
                % (len(actual["records"]),)
            )
    for expected_record in expected.get("records", []):
        if not isinstance(expected_record, dict):
            mismatches.append("records: malformed expected record entry")
            continue
        record_id = expected_record.get("id")
        match = None
        for entry in actual["records"]:
            if entry.get("id") == record_id:
                match = entry
                break
        if match is None:
            mismatches.append("records: no record with id %r" % (record_id,))
            continue
        if "verdict" in expected_record and expected_record["verdict"] != match.get(
            "verdict"
        ):
            mismatches.append(
                "records: verdict for id %r expected %r, got %r"
                % (record_id, expected_record["verdict"], match.get("verdict"))
            )
            continue
        if "errors" in expected_record and sorted(
            set(expected_record["errors"])
        ) != sorted(set(match.get("errors", ()))):
            mismatches.append(
                "records: errors for id %r expected %s, got %s"
                % (
                    record_id,
                    sorted(set(expected_record["errors"])),
                    sorted(set(match.get("errors", ()))),
                )
            )
            continue
        subset_expected = {
            key: value
            for key, value in expected_record.items()
            if key not in ("id", "verdict", "errors")
        }
        if not _recursive_subset(subset_expected, match):
            mismatches.append("records: subset mismatch for id %r" % (record_id,))
    return mismatches


# ---------------------------------------------------------------------------
# Suite
# ---------------------------------------------------------------------------


def run_vectors(
    root: Path,
    *,
    default_tsa_trust: bytes | None = None,
    skipper: CheckSkipper | None = None,
) -> dict[str, Any]:
    """Run every case under ``root``; return a deterministic vectors report."""
    if not root.exists() or not root.is_dir():
        raise UsageError("vector suite directory does not exist")
    cases = _discover_cases(root)
    if not cases:
        raise UsageError("no expected.json files found in the vector suite")
    active_skipper = skipper if skipper is not None else CheckSkipper()
    case_results: list[dict[str, Any]] = []
    input_hasher = hashlib.sha256()
    input_hasher.update(b"weave-vectors/1\n")
    input_size = 0
    for case_dir in cases:
        expected_path = case_dir / "expected.json"
        expected_bytes = expected_path.read_bytes()
        input_hasher.update(case_dir.name.encode("utf-8", "surrogatepass"))
        input_hasher.update(b"\0")
        input_hasher.update(hashlib.sha256(expected_bytes).digest())
        input_size += len(expected_bytes)
        # Definition phase: a UsageError or OSError leaves the run (exit 2).
        expected = _parse_expected(expected_bytes, case_dir)
        definition = _define_case(
            case_dir, expected, _find_suite_root(case_dir), default_tsa_trust
        )
        # Verification phase: a WeaveError or ValueError is a defect of this
        # implementation, recorded as a mismatch that names the case. A
        # UsageError or OSError leaves the run (exit 2); any other exception is
        # not caught and ends the run with a traceback (exit 1, no report).
        try:
            result = _run_case(definition, active_skipper)
        except (WeaveError, ValueError) as error:
            result = {
                "id": definition.case_id,
                "mismatches": ["case error: %s" % error],
                "ok": False,
                "verdict": None,
            }
        case_results.append(result)
    matched = sum(1 for result in case_results if result["ok"])
    total = len(case_results)
    verdict = "valid" if matched == total else "invalid"
    report = report_module.build_report(
        target="vectors",
        verdict=verdict,
        input_sha256="sha256:" + input_hasher.hexdigest(),
        input_size=input_size,
        records=[],
        checks_disabled=active_skipper.tokens,
        limitations=[],
    )
    # Vectors report summary is case-based (decision #34 / spec §14.6):
    # {"case_count", "matched", "mismatched"} instead of record-verdict counts.
    report["summary"] = {
        "case_count": total,
        "matched": matched,
        "mismatched": total - matched,
    }
    report["cases"] = case_results
    return report
