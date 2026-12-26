# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""The local policy ``weave-policy/1`` (§6), the only source of trust.

Every defect is a :class:`UsageError` (exit code 2, no report).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .. import canonical, operator_input
from ..errors import UsageError, WeaveError
from . import encoding
from .encoding import is_digest, is_identity, is_integer, is_ts
from .suites import SUITES

FORMAT = "weave-policy/1"
MAX_BYTES = 1_048_576
APPROVED, DEPRECATED, PROHIBITED = "approved", "deprecated", "prohibited"


@dataclass(frozen=True)
class Anchor:
    inception: str
    head: str | None


@dataclass(frozen=True)
class SuiteState:
    state: str
    cutoff: str | None


@dataclass(frozen=True)
class Policy:
    digest: str
    version: int
    evaluation_time: str
    suites: dict[str, SuiteState]
    digest_cutoff: str | None
    anchors: dict[str, Anchor]
    #: TSA certificate fingerprint -> cutoff.
    tsa: dict[str, "str | None"]

    def passes(self, cutoff: str | None, bound: str | None) -> bool:
        """``pass(C)`` of §5.8 for the evidence bound ``B``."""
        return (
            cutoff is None
            or self.evaluation_time < cutoff
            or (bound is not None and bound <= cutoff)
        )

    @property
    def digest_expired(self) -> bool:
        return self.digest_cutoff is not None and self.evaluation_time >= self.digest_cutoff

    def suite_error(self, suite: str, bound: str | None) -> str | None:
        """The two suite tests of §5.8."""
        state = self.suites[suite]
        if state.state == PROHIBITED:
            return "E_SUITE_PROHIBITED"
        if not self.passes(state.cutoff, bound):
            return "E_SUITE_CUTOFF"
        return None

    def report(self) -> dict[str, Any]:
        return {
            "digest": self.digest,
            "evaluation_time": self.evaluation_time,
            "version": self.version,
        }


def _require(condition: bool, what: str) -> None:
    if not condition:
        raise UsageError("--policy: %s" % what)


def _closed(value: Any, members: tuple[str, ...], what: str) -> None:
    _require(isinstance(value, dict) and set(value) == set(members), what + " is malformed")


def _is_ts_or_null(value: Any) -> bool:
    return value is None or is_ts(value)


def _sorted_entries(value: Any, limit: int, members: tuple[str, ...], key: str, what: str) -> list:
    _require(isinstance(value, list) and len(value) <= limit, what + " is not an array in its limits")
    for entry in value:
        _closed(entry, members, "an entry of " + what)
        _require(isinstance(entry[key], str), "an entry of " + what + " is malformed")
    _require(
        all(a[key] < b[key] for a, b in zip(value, value[1:])),
        what + " is not sorted or has a duplicate",
    )
    return value


def parse(data: bytes) -> Policy:
    if len(data) > MAX_BYTES:
        raise UsageError("--policy: the file is larger than %d bytes" % MAX_BYTES)
    if data.startswith(b"\xef\xbb\xbf"):
        raise UsageError("--policy: a byte order mark is not permitted")
    try:
        value = canonical.parse_text(data.decode("utf-8"), require_object=True)
        canonical_bytes = canonical.canonicalize(value)
    except UnicodeDecodeError as error:
        raise UsageError("--policy: the file is not UTF-8") from error
    except WeaveError as error:
        raise UsageError("--policy: %s" % error.code) from error
    _closed(
        value,
        ("format", "version", "evaluation_time", "suites", "digest_cutoff", "anchors", "tsa"),
        "the policy object",
    )
    _require(value["format"] == FORMAT, "format is not " + FORMAT)
    _require(is_integer(value["version"], 1, canonical.MAX_SAFE_INTEGER), "version is malformed")
    _require(is_ts(value["evaluation_time"]), "evaluation_time is not a TS")
    _require(_is_ts_or_null(value["digest_cutoff"]), "digest_cutoff is malformed")
    _closed(value["suites"], tuple(SUITES), "suites")
    suites = {}
    for name, state in value["suites"].items():
        _closed(state, ("cutoff", "state"), "the state of a suite")
        _require(
            state["state"] in (APPROVED, DEPRECATED, PROHIBITED), "the state of a suite is unknown"
        )
        _require(_is_ts_or_null(state["cutoff"]), "the cutoff of a suite is malformed")
        _require(
            state["cutoff"] is None or state["state"] == DEPRECATED,
            "only a deprecated suite has a cutoff",
        )
        suites[name] = SuiteState(state["state"], state["cutoff"])
    anchors = {}
    for entry in _sorted_entries(
        value["anchors"], 10_000, ("head", "identity", "inception"), "identity", "anchors"
    ):
        _require(
            is_identity(entry["identity"])
            and is_digest(entry["inception"])
            and (entry["head"] is None or is_digest(entry["head"])),
            "an entry of anchors is malformed",
        )
        anchors[entry["identity"]] = Anchor(entry["inception"], entry["head"])
    tsa = {}
    for entry in _sorted_entries(value["tsa"], 256, ("certificate", "cutoff"), "certificate", "tsa"):
        _require(
            is_digest(entry["certificate"]) and _is_ts_or_null(entry["cutoff"]),
            "an entry of tsa is malformed",
        )
        tsa[entry["certificate"]] = entry["cutoff"]
    return Policy(
        digest=encoding.digest(encoding.POLICY, canonical_bytes),
        version=value["version"],
        evaluation_time=value["evaluation_time"],
        suites=suites,
        digest_cutoff=value["digest_cutoff"],
        anchors=anchors,
        tsa=tsa,
    )


def load(path: Path) -> Policy:
    return parse(operator_input.read_bounded_file(path, "--policy", MAX_BYTES))
