# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""The ``hyphaweave-verify`` command line interface (spec §14.1).

``hyphaweave-verify record <file>``, ``container <dir|zip>``, ``vectors <dir>``,
``--help`` and ``--version``. stdout carries exactly one deterministic JSON
report per verification run; usage and IO errors go to stderr and exit 2.
Exit codes: 0 = valid (or all vector cases matched), 1 = invalid/unverifiable or
a vector mismatch, 2 = usage/IO error, 3 = the test-only check-skip hook
disabled at least one check (report emitted, ``checks_disabled`` non-empty).
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from . import container as container_module
from . import report as report_module
from . import rules
from . import verifier
from .errors import CheckSkipper, UsageError, WeaveError
from .report import LIMITATION_OFFLINE_CONTEXT, record_verdict
from .timestamps import load_trust_anchor_file
from .v2 import selected as v2_selected
from .verifier import MAX_RECORD_BYTES

PROGRAM = "hyphaweave-verify"
EXIT_VALID = 0
EXIT_MISMATCH = 1
EXIT_USAGE = 2
EXIT_HOOK_DISABLED = 3



# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------


_STRICT_REVOCATIONS_HELP = (
    "with --spec-version 1.0 only (version 1.1 has this rule itself): the time a key "
    "revocation claims decides nothing and no revocation disables another; every "
    "revocation whose own checks pass takes effect"
)

_SPEC_VERSION_HELP = (
    "version of the weave-record/1 specification text to apply (default %s). Version 1.1 "
    "never accepts a signature by a key with a key-compromise revocation and does not "
    "order revocations by the time they claim; 1.0 is the earlier text"
    % rules.DEFAULT_SPEC_VERSION
)


def _add_spec_version(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--spec-version",
        choices=rules.SPEC_VERSIONS,
        default=rules.DEFAULT_SPEC_VERSION,
        help=_SPEC_VERSION_HELP,
    )


def _strict_options(namespace: argparse.Namespace) -> list[str]:
    """The stricter-than-version-1.0 options in use, as the report names them.

    Under version 1.1 both rules are the specification's own, the options change
    nothing and the report does not name them.
    """
    names = []
    if namespace.spec_version != rules.SPEC_VERSION_1_0:
        return names
    if getattr(namespace, "no_compromise_rescue", False):
        names.append("no-compromise-rescue")
    if getattr(namespace, "strict_revocations", False):
        names.append("strict-revocations")
    return names


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROGRAM,
        description="Reference verifier for the weave-record/1 exchange format (versions 1.0 and 1.1).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version="%s %s (report_version 1)" % (PROGRAM, __version__),
    )
    parser.add_argument(
        "--test-hooks",
        action="store_true",
        help=(
            "enable the test-only check-skip hook (spec §14.7); reads "
            "WEAVE_VERIFY_SKIP_CHECKS and exits 3 when a check was skipped"
        ),
    )
    subparsers = parser.add_subparsers(dest="command", metavar="command")

    record = subparsers.add_parser("record", help="verify one record file")
    record.add_argument("file", help="path to the record JSON file")
    record.add_argument("--keys", metavar="DIR", help="directory of key-lifecycle records")
    record.add_argument("--strict-revocations", action="store_true", help=_STRICT_REVOCATIONS_HELP)
    _add_spec_version(record)
    record.add_argument("--json", action="store_true", help="emit JSON (the default)")

    container = subparsers.add_parser("container", help="verify a container directory or zip")
    container.add_argument("path", help="container directory or zip file")
    container.add_argument("--keys", metavar="DIR", help="directory of key-lifecycle records")
    container.add_argument("--tsa-trust", metavar="PEM", help="TSA trust anchors (PEM bundle)")
    container.add_argument("--previous", metavar="DIR", help="previous container")
    container.add_argument(
        "--strict-revocations", action="store_true", help=_STRICT_REVOCATIONS_HELP
    )
    container.add_argument(
        "--no-compromise-rescue",
        action="store_true",
        help=(
            "with --spec-version 1.0 only (version 1.1 has this rule itself): no "
            "timestamp receipt rescues a signature by a key with a key-compromise "
            "revocation (such a signature is E_KEY_COMPROMISED). A receipt covers "
            "content, not signatures"
        ),
    )
    _add_spec_version(container)
    container.add_argument("--json", action="store_true", help="emit JSON (the default)")

    vectors = subparsers.add_parser("vectors", help="run every vector case under a directory")
    vectors.add_argument("directory", help="vector suite root")
    vectors.add_argument("--tsa-trust", metavar="PEM", help="default TSA trust anchors")
    vectors.add_argument(
        "--spec-version",
        choices=rules.SPEC_VERSIONS,
        default=rules.DEFAULT_SPEC_VERSION,
        help=(
            "version of the specification text for the cases that do not name one in "
            "their args (default %s); the frozen set of version 1.0 needs 1.0"
            % rules.DEFAULT_SPEC_VERSION
        ),
    )
    vectors.add_argument("--json", action="store_true", help="emit JSON (the default)")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point; returns the process exit code."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    if v2_selected(arguments):
        # weave-record-2 §1.2: only the operator selects version 2, by --policy.
        from .v2 import cli as v2_cli

        return v2_cli.main(arguments)
    parser = build_parser()
    try:
        namespace = parser.parse_args(arguments)
    except SystemExit as exit_signal:  # argparse already printed help/usage
        return int(exit_signal.code) if exit_signal.code is not None else EXIT_VALID
    if namespace.command is None:
        parser.print_usage(sys.stderr)
        return EXIT_USAGE
    strict_options = _strict_options(namespace)
    rules.SPEC_VERSION.set(namespace.spec_version)
    verifier.STRICT_REVOCATIONS.set("strict-revocations" in strict_options)
    try:
        skipper = CheckSkipper.from_env(bool(namespace.test_hooks))
        if namespace.command == "record":
            report = _run_record(namespace, skipper)
        elif namespace.command == "container":
            report = _run_container(namespace, skipper)
        else:
            report = _run_vectors(namespace, skipper)
    except UsageError as error:
        print("%s: %s" % (PROGRAM, error), file=sys.stderr)
        return EXIT_USAGE
    except OSError as error:
        print("%s: I/O error: %s" % (PROGRAM, error.strerror or error), file=sys.stderr)
        return EXIT_USAGE
    if namespace.spec_version != rules.SPEC_VERSION_1_0:
        # §14.6 (version 1.1): the version of the text that was applied. A report
        # without this member was made under version 1.0.
        report["spec_version"] = namespace.spec_version
    if strict_options:
        # Not a member of the specification's report (§14.6): present only when an
        # option that is stricter than version 1.0 was used with that version.
        report["strict_options"] = strict_options
    output = report_module.serialize(report)
    sys.stdout.buffer.write(output)
    sys.stdout.buffer.flush()
    if report.get("checks_disabled"):
        # A skipped check is never reported as an ordinary success (S13/§14.8).
        return EXIT_HOOK_DISABLED
    return EXIT_VALID if report["verdict"] in ("valid", "erased") else EXIT_MISMATCH



# ---------------------------------------------------------------------------
# record
# ---------------------------------------------------------------------------


_READ_CHUNK_BYTES = 1 << 20


def _read_limited(
    path: Path, limit: int
) -> tuple[bytes, int | None, str | None]:
    """Read a file with a hard stop at ``limit + 1`` bytes (spec §13/S4).

    Returns ``(bytes, size, sha256_hex)``. When the input exceeds the limit the
    read stops immediately and both identity values are ``None``: the full input
    was never read, so §14.6 requires ``input.sha256``/``input.size`` to be
    ``null`` rather than hashing an oversized file to completion.
    """
    digest = hashlib.sha256()
    kept = bytearray()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(_READ_CHUNK_BYTES)
            if not chunk:
                break
            digest.update(chunk)
            kept.extend(chunk)
            if len(kept) > limit:
                return bytes(kept[: limit + 1]), None, None
    return bytes(kept), len(kept), digest.hexdigest()


def _run_record(namespace: argparse.Namespace, skipper: CheckSkipper) -> dict:
    path = Path(namespace.file)
    raw, size, sha_hex = _read_limited(path, MAX_RECORD_BYTES)
    keyset_loaded, keyset_views = _load_keyset(namespace.keys)

    limitations = [LIMITATION_OFFLINE_CONTEXT]
    if sha_hex is None:
        # The record exceeded MAX_RECORD_BYTES; the read stopped and the input
        # identity is unknown (§13/S4, §14.6 null rule).
        return _record_report_for_error(
            "E_JSON_SIZE", None, None, skipper, limitations
        )
    input_sha = "sha256:" + sha_hex
    try:
        loaded = verifier.load_record_bytes(raw, source="record")
    except WeaveError as error:
        return _record_report_for_error(error.code, input_sha, size, skipper, limitations)

    target_view, _context_views = verifier.verify_single_record(
        loaded, keyset_loaded, verified_timestamps=()
    )
    entry = _record_entry(target_view, skipper)
    verdict = entry["verdict"]
    limitations = [LIMITATION_OFFLINE_CONTEXT, *_record_limitations(target_view, verdict)]
    report = report_module.build_report(
        target="record",
        verdict=verdict,
        input_sha256=input_sha,
        input_size=size,
        records=[entry],
        checks_disabled=skipper.tokens,
        limitations=limitations,
    )
    return report



def _record_entry(view: verifier.RecordView, skipper: CheckSkipper) -> dict:
    entry = container_module._record_report_entry(view)
    filtered_errors = [code for code in entry["errors"] if not skipper.skip_error(code)]
    entry["errors"] = sorted(set(filtered_errors))
    if view.placeholder is None:
        entry["verdict"] = record_verdict(filtered_errors)
    return entry


def _record_report_for_error(
    code: str,
    input_sha: str | None,
    size: int | None,
    skipper: CheckSkipper,
    limitations: list[str],
) -> dict:
    filtered = [candidate for candidate in [code] if not skipper.skip_error(candidate)]
    verdict = record_verdict(filtered) if filtered else "valid"
    entry = report_module.record_entry(
        digest=None,
        record_id=None,
        kind=None,
        stage=None,
        origin=None,
        kind_known=None,
        verdict=verdict,
        errors=filtered,
        notices=[],
        refs=[],
        sigs=[],
    )
    return report_module.build_report(
        target="record",
        verdict=verdict,
        input_sha256=input_sha,
        input_size=size,
        records=[entry],
        checks_disabled=skipper.tokens,
        limitations=limitations,
    )


def _record_limitations(view: verifier.RecordView, verdict: str) -> list[str]:
    """The record-target limitation identifiers (S12; same rule as containers).

    S2-FIX3 F78 (§14.9, the S2 reading of F37): `L_LABELS_ARE_CLAIMS` and
    `L_ERASED_*` are facts about the record as parsed, the same for a record
    target as for the records of a container: a JSON object with a top-level
    ``labels`` member, and one whose ``kind`` is ``weave.erased``, whether or
    not the record then passes its envelope or §4.5 structure.
    """
    envelope = view.envelope
    value = view.loaded.value
    return report_module.record_limitations(
        notices=view.notices,
        verdict=verdict,
        kind_known=envelope.kind_known if envelope is not None else False,
        placeholder=verifier.erase.looks_like_placeholder(value),
        has_labels=isinstance(value, dict) and "labels" in value,
        standalone=True,
    )


def _load_keyset(
    keys_path: str | None,
) -> tuple[list[verifier.LoadedRecord], list[verifier.RecordView]]:
    if not keys_path:
        return [], []
    loaded = verifier.load_keyset_directory(Path(keys_path))
    views = verifier.verify_record_set(loaded)
    return loaded, views


# ---------------------------------------------------------------------------
# container
# ---------------------------------------------------------------------------


def _run_container(namespace: argparse.Namespace, skipper: CheckSkipper) -> dict:
    path = Path(namespace.path)
    if not path.exists():
        raise UsageError("container path does not exist")
    keyset_loaded, keyset_views = _load_keyset(namespace.keys)
    tsa_trust = None
    if namespace.tsa_trust:
        # W4/§14.1: unreadable or malformed anchors are a usage error naming the
        # file (exit 2, no report), checked before any verification.
        tsa_trust = load_trust_anchor_file(Path(namespace.tsa_trust))
    previous = Path(namespace.previous) if namespace.previous else None
    verification = container_module.verify_container(
        path,
        keyset_records=keyset_loaded,
        keyset_views=keyset_views,
        tsa_trust=tsa_trust,
        previous_container=previous,
        skipper=skipper,
        compromise_rescue=not namespace.no_compromise_rescue,
    )
    return verification.report


# ---------------------------------------------------------------------------
# vectors
# ---------------------------------------------------------------------------


def _run_vectors(namespace: argparse.Namespace, skipper: CheckSkipper) -> dict:
    from . import vectors_runner

    default_tsa_trust = None
    if namespace.tsa_trust:
        default_tsa_trust = load_trust_anchor_file(Path(namespace.tsa_trust))
    return vectors_runner.run_vectors(
        Path(namespace.directory), default_tsa_trust=default_tsa_trust, skipper=skipper
    )


if __name__ == "__main__":  # pragma: no cover - exercised by python -m
    sys.exit(main())
