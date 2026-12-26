# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""The version 2 commands (§11.1): inputs, limits of ``--context`` and exit codes."""

from __future__ import annotations

import argparse
import hashlib
import os
import stat
import sys
from pathlib import Path
from typing import Sequence

from .. import operator_input
from ..errors import UsageError
from . import container as container_module
from . import policy as policy_module
from . import records, report
from .codes import ERASED, VALID
from .policy import Policy
from .records import RecordFile

PROGRAM = "hyphaweave-verify"
MAX_CONTEXT_FILES = 50_000
MAX_CONTEXT_BYTES = 268_435_456


class _Once(argparse.Action):
    """An option that may be given once: a second policy must not win silently."""

    def __call__(self, parser, namespace, values, option_string=None):  # type: ignore[no-untyped-def]
        if getattr(namespace, self.dest) is not None:
            parser.error("%s is given twice" % option_string)
        setattr(namespace, self.dest, values)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROGRAM,
        description="Verifier for the draft format weave-record/2 (selected by --policy).",
        allow_abbrev=False,
    )
    commands = parser.add_subparsers(dest="command", metavar="command", required=True)
    for name, target in (("record", "record JSON file"), ("container", "container directory or zip")):
        command = commands.add_parser(name, allow_abbrev=False, help="verify one " + target)
        command.add_argument("path", help=target)
        command.add_argument("--policy", metavar="FILE", action=_Once, required=True)
        command.add_argument("--context", metavar="DIR", action=_Once)
    return parser


def _read_context(directory: Path) -> list[RecordFile]:
    """The files of ``--context``; every defect is a usage error."""
    operator_input.path_kind(directory, "--context", allowed=(operator_input.DIRECTORY,))
    paths = []
    with os.scandir(os.fsencode(directory)) as entries:
        for entry in entries:
            if not entry.name.endswith(b".json") or entry.is_dir(follow_symlinks=False):
                continue
            if not entry.is_file(follow_symlinks=False):
                raise UsageError("--context: %r is not a regular file" % entry.name)
            paths.append(entry.path)
            if len(paths) > MAX_CONTEXT_FILES:
                raise UsageError("--context: more than %d files" % MAX_CONTEXT_FILES)
    loaded, total = [], 0
    for path in sorted(paths):
        data = operator_input.read_bounded_file(
            Path(os.fsdecode(path)), "--context", records.MAX_RECORD_BYTES
        )
        total += len(data)
        if total > MAX_CONTEXT_BYTES:
            raise UsageError("--context: more than %d bytes" % MAX_CONTEXT_BYTES)
        record = records.load_record(data, is_target=False)
        if not record.well_formed:
            raise UsageError("--context: %r: %s" % (os.path.basename(path), record.error))
        loaded.append(record)
    return loaded


def _read_record(path: Path) -> bytes | None:
    """The record file, or ``None`` above its limit."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as handle:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise UsageError("%s is not a regular file" % path)
        data = handle.read(records.MAX_RECORD_BYTES + 1)
    return data if len(data) <= records.MAX_RECORD_BYTES else None


def _verify_record(path: Path, policy: Policy, context: list[RecordFile]) -> tuple[str, bytes]:
    operator_input.path_kind(path, "record", allowed=(operator_input.FILE,))
    data = _read_record(path)
    if data is None:
        record = RecordFile(None, error="E_JSON_SIZE", is_target=True)
        return report.report_record(record, context, policy, None, None)
    record = records.load_record(data, is_target=True)
    if record.well_formed:  # R5
        if container_module.record_work([record, *context]) > container_module.MAX_WORK:
            record.error = "E_WORK_LIMIT"
        elif policy.digest_expired:
            record.error = "E_DIGEST_CUTOFF"
    digest = "sha384:" + hashlib.sha384(data).hexdigest()
    return report.report_record(record, context, policy, digest, len(data))


def _verify_container(path: Path, policy: Policy, context: list[RecordFile]) -> tuple[str, bytes]:
    kind = operator_input.path_kind(
        path, "container", allowed=(operator_input.FILE, operator_input.DIRECTORY)
    )
    container = container_module.load(
        path, is_directory=kind == operator_input.DIRECTORY, context=context
    )
    return report.report_container(container, context, policy)


def _run(arguments: argparse.Namespace) -> tuple[str, bytes]:
    policy = policy_module.load(Path(arguments.policy))
    context = []
    if arguments.context is not None:
        if policy.digest_expired:
            raise UsageError("--context cannot be used after the digest cutoff (§6.3)")
        context = _read_context(Path(arguments.context))
    verify = _verify_record if arguments.command == "record" else _verify_container
    return verify(Path(arguments.path), policy, context)


def main(arguments: Sequence[str]) -> int:
    """Exit codes of §11.5: 0 valid or erased, 1 otherwise, 2 usage or I/O error."""
    try:
        namespace = build_parser().parse_args(list(arguments))
    except SystemExit as signal:  # argparse has printed the help or the error
        return int(signal.code or 0)
    try:
        verdict, output = _run(namespace)
    except UsageError as error:
        print("%s: %s" % (PROGRAM, error), file=sys.stderr)
        return 2
    except OSError as error:
        print("%s: I/O error: %s" % (PROGRAM, error.strerror or error), file=sys.stderr)
        return 2
    except Exception as error:  # noqa: BLE001 - fail closed: no report, no traceback
        print("%s: internal error: %s" % (PROGRAM, type(error).__name__), file=sys.stderr)
        return 2
    sys.stdout.buffer.write(output)
    sys.stdout.buffer.flush()
    return 0 if verdict in (VALID, ERASED) else 1
